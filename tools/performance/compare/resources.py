"""Per-process resource observations and the shared sampling lifecycle."""

from __future__ import annotations

from collections import Counter
from subprocess import Popen
from threading import Event, Thread, TIMEOUT_MAX
from typing import Callable, Generic, Protocol, TypeVar

from native_resources import COUNTER_FIELDS, Reason, Sample, SamplingRefused, sample


_CPU_METRICS = {"cpu_user_ns": "cpu_user_seconds", "cpu_system_ns": "cpu_system_seconds"}
_COUNTER_FIELDS = (*_CPU_METRICS, *COUNTER_FIELDS)
CPU_METRICS = tuple(_CPU_METRICS.values())
DELTA_METRICS = (*CPU_METRICS, *COUNTER_FIELDS)
SAMPLED_MEMORY_FIELDS = (
    ("rss_current_bytes", "rss_sampled_peak_bytes", "rss_complete_sweeps"),
    ("physical_footprint_current_bytes", "physical_footprint_sampled_peak_bytes", "physical_footprint_complete_sweeps"),
)
_MAX_REASON_KINDS = 16


def _identity(observation: Sample) -> tuple | None:
    if observation.process_start_marker is None or observation.process_start_marker_unit is None:
        return None
    return (observation.pid, observation.platform, observation.source,
            observation.process_start_marker, observation.process_start_marker_unit)


def _cpu_seconds(counters: dict[str, int | None]) -> dict[str, float | None]:
    return {metric: counter / 1_000_000_000 if (counter := counters[field]) is not None else None
            for field, metric in _CPU_METRICS.items()}


class _ActorPhase:
    def __init__(self, name: str, process: Popen[bytes]):
        self.name = name
        self.process = process
        self.first: Sample | None = None
        self.identity: tuple | None = None
        self.identity_changed = False
        self.refused = False
        self.samples = 0
        self.sampled_peaks: dict[str, int] = {}
        self.last_counters: dict[str, int] = {}
        self.regressed: set[str] = set()
        self.reasons: Counter = Counter()

    def note(self, reason: Reason) -> None:
        key = (reason.scope, reason.code)
        if key not in self.reasons and len(self.reasons) >= _MAX_REASON_KINDS:
            key = ("sampler", "additional-reasons")
        self.reasons[key] += 1

    @property
    def valid(self) -> bool:
        return not (self.identity_changed or self.refused)

    @property
    def periodic(self) -> bool:
        return (self.valid and self.first is not None
                and all(reason.scope != "platform" for reason in self.first.reasons))

    def baseline(self) -> Sample | None:
        self.first = self.observe(endpoint=True)
        return self.first

    def observe(self, *, endpoint: bool = False) -> Sample | None:
        if not self.valid:
            return None
        try:
            value = sample(self.process, storage_io=endpoint)
        except SamplingRefused as error:
            self.note(error.reason)
            self.refused = True
            return None
        self.samples += 1
        for reason in value.reasons:
            self.note(reason)
        if value.process_exited_observed is True:
            self.refused = True
            self.note(Reason("owner", "exited-during-observation"))
            return None

        identity = _identity(value)
        if identity is not None:
            if self.identity is not None and identity != self.identity:
                self.identity_changed = True
                self.note(Reason("owner", "process-identity-changed"))
                return None
            self.identity = identity

        for field, peak, _ in SAMPLED_MEMORY_FIELDS:
            if (current := getattr(value, field)) is not None:
                self.sampled_peaks[peak] = max(self.sampled_peaks.get(peak, current), current)
        for field in _COUNTER_FIELDS:
            counter = getattr(value, field)
            if counter is None or identity is None:
                continue
            if field in self.last_counters and counter < self.last_counters[field]:
                self.regressed.add(field)
                self.note(Reason(field, "counter-regressed"))
            self.last_counters[field] = counter
        return value

    def lifetime_cpu(self, observation: Sample | None) -> dict[str, float | None]:
        if observation is None:
            return dict.fromkeys(CPU_METRICS)
        if _identity(observation) is None:
            self.note(Reason("owner", "endpoint-identity-unavailable"))
            return dict.fromkeys(CPU_METRICS)
        return _cpu_seconds({field: getattr(observation, field) for field in _CPU_METRICS})

    def report(self, last: Sample | None) -> dict:
        valid = self.valid
        first = self.first
        elapsed = None
        deltas = dict.fromkeys(_COUNTER_FIELDS)
        if first is not None and last is not None and valid:
            elapsed = last.observed_monotonic_ns - first.observed_monotonic_ns
            identity = _identity(first)
            if identity is None or identity != _identity(last):
                self.note(Reason("owner", "endpoint-identity-unavailable"))
            else:
                for field in _COUNTER_FIELDS:
                    start, end = getattr(first, field), getattr(last, field)
                    if start is not None and end is not None and field not in self.regressed:
                        deltas[field] = end - start

        origin = last or first
        return {
            "phase": self.name,
            "source": origin.source if origin else None,
            "process_identity": _identity(last) if last is not None and valid else None,
            "samples": self.samples,
            "elapsed_ns": elapsed,
            **_cpu_seconds(deltas),
            **{field: deltas[field] for field in COUNTER_FIELDS},
            **{field: getattr(last, field) if last and valid else None
               for field, _, _ in SAMPLED_MEMORY_FIELDS},
            **{peak: self.sampled_peaks.get(peak) if valid else None
               for _, peak, _ in SAMPLED_MEMORY_FIELDS},
            "rss_lifetime_peak_bytes": last.rss_peak_bytes if last and valid else None,
            "unavailable": [{"scope": scope, "code": code, "count": count}
                            for (scope, code), count in sorted(self.reasons.items())],
        }


class _Phase(Protocol):
    def begin(self) -> bool: ...
    def tick(self) -> bool: ...


_PhaseType = TypeVar("_PhaseType", bound=_Phase)


class _SamplingController(Generic[_PhaseType]):
    """Own the observation worker while the caller keeps actors unreaped.

    The calling thread starts and ends each phase. It must not poll, wait for,
    or mutate the child while observations are active. Context cleanup stops
    observations without taking a final sample if the workload fails.
    """

    def __init__(self, interval: float, phase_factory: Callable[[str], _PhaseType]):
        if type(interval) not in (int, float) or not 0 < interval <= TIMEOUT_MAX:
            raise ValueError("resource sample interval must be positive and within the thread timeout range")
        self._interval = interval
        self._phase_factory = phase_factory
        self._entered = False
        self._phase: _PhaseType | None = None
        self._worker: tuple[Thread, Event, Event] | None = None
        self._error: Exception | None = None

    def __enter__(self) -> _SamplingController:
        if self._entered:
            raise RuntimeError("resource sampler context already entered")
        self._entered = True
        return self

    def _new_phase(self, phase: str) -> _PhaseType:
        if not self._entered or self._phase is not None:
            raise RuntimeError("resource sampling requires an idle sampler context")
        return self._phase_factory(phase)

    def begin(self, phase: str) -> None:
        self._phase = state = self._new_phase(phase)
        if not state.begin():
            return

        stop, finished = Event(), Event()
        thread = Thread(target=self._collect, args=(state, stop, finished), name="process-resources")
        self._worker = (thread, stop, finished)
        thread.start()

    def _collect(self, state: _Phase, stop: Event, finished: Event) -> None:
        try:
            while not stop.wait(self._interval):
                if not state.tick():
                    return
        except Exception as error:
            self._error = error
        finally:
            finished.set()

    def _join(self) -> None:
        if self._worker is not None:
            thread, stop, finished = self._worker
            stop.set()
            if thread.ident is not None:
                # Wait for the last read to finish even if joining is interrupted.
                finished.wait()
                thread.join()
            self._worker = None

    def _complete(self) -> _PhaseType:
        if self._phase is None:
            raise RuntimeError("no active resource sampling phase")
        self._join()
        state, self._phase = self._phase, None
        error, self._error = self._error, None
        if error is not None:
            raise error
        return state

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self._join()
        self._phase = None
        self._error = None
        self._entered = False
