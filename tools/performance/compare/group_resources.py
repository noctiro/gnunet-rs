"""Per-actor and swept group measurements of explicitly owned processes."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from subprocess import Popen
import time

from native_resources import Reason, Sample, linux_cpu_ticks, sample_pss
from resources import CPU_METRICS, DELTA_METRICS, SAMPLED_MEMORY_FIELDS, _ActorPhase, _SamplingController


_PSS_METRIC = "pss_current_bytes"
MEMORY_METRICS = (*(field for field, _, _ in SAMPLED_MEMORY_FIELDS), _PSS_METRIC)
READINESS_METRICS = (*CPU_METRICS, *MEMORY_METRICS)
_TOTAL_METRICS = (*DELTA_METRICS, *MEMORY_METRICS)
GROUP_PEAK_METRICS = tuple(peak for _, peak, _ in SAMPLED_MEMORY_FIELDS)
GROUP_COMPLETE_SWEEP_METRICS = tuple(count for _, _, count in SAMPLED_MEMORY_FIELDS)
GROUP_METRICS = (*_TOTAL_METRICS, *GROUP_PEAK_METRICS)


def _complete_total(actors: dict[str, dict], metric: str) -> int | float | None:
    values = [report[metric] for report in actors.values()]
    return None if None in values else sum(values)


class _GroupPhase:
    def __init__(self, name: str, processes: tuple[tuple[str, Popen[bytes]], ...]):
        self.name = name
        self.actors = tuple((label, _ActorPhase(name, process)) for label, process in processes)
        self.sweeps = 0
        self.complete_sweeps = dict.fromkeys(GROUP_COMPLETE_SWEEP_METRICS, 0)
        self.sampled_peaks: dict[str, int] = {}
        self.started_ns = 0

    def _record_sweep(self, observations: Iterable[Sample | None]) -> None:
        totals: dict[str, int | None] = dict.fromkeys(GROUP_COMPLETE_SWEEP_METRICS, 0)
        for observation in observations:
            for field, _, count in SAMPLED_MEMORY_FIELDS:
                previous = totals[count]
                value = getattr(observation, field, None)
                totals[count] = None if previous is None or value is None else previous + value
        self.sweeps += 1
        for _, peak, count in SAMPLED_MEMORY_FIELDS:
            if (total := totals[count]) is not None:
                self.complete_sweeps[count] += 1
                self.sampled_peaks[peak] = max(self.sampled_peaks.get(peak, total), total)

    def begin(self) -> bool:
        self.started_ns = time.monotonic_ns()
        self._record_sweep(actor.baseline() for _, actor in self.actors)
        return any(actor.periodic for _, actor in self.actors)

    def tick(self) -> bool:
        self._record_sweep(actor.observe() if actor.periodic else None for _, actor in self.actors)
        return any(actor.periodic for _, actor in self.actors)

    def _actor_reports(self, endpoints: dict[str, Sample | None], *, endpoint_pss: bool) -> dict[str, dict]:
        actors = {}
        for label, actor in self.actors:
            last, pss = endpoints[label], None
            if endpoint_pss:
                value = (sample_pss(actor.process, last) if last is not None else
                         Reason(_PSS_METRIC, "valid-endpoint-required"))
                if isinstance(value, Reason):
                    actor.note(value)
                else:
                    pss = value
            actors[label] = actor.report(last)
            actors[label][_PSS_METRIC] = pss
        return actors

    def _cpu_quantization_seconds(self) -> float | None:
        # User and system counters each round by up to one tick per actor.
        return 2 * len(self.actors) / ticks if (ticks := linux_cpu_ticks()) else None

    def readiness(self) -> dict:
        started_ns = time.monotonic_ns()
        endpoints = {label: actor.observe() for label, actor in self.actors}
        cpu = {label: actor.lifetime_cpu(endpoints[label]) for label, actor in self.actors}
        reports = self._actor_reports(endpoints, endpoint_pss=True)
        fields = (*MEMORY_METRICS, "rss_lifetime_peak_bytes", "source", "unavailable")
        actors = {label: {field: report[field] for field in fields} | cpu[label] for label, report in reports.items()}
        return {
            "observation_elapsed_ns": time.monotonic_ns() - started_ns,
            "cpu_quantization_seconds": self._cpu_quantization_seconds(),
            "actors": actors,
            "total": {metric: _complete_total(actors, metric) for metric in READINESS_METRICS},
        }

    def end(self, *, endpoint_pss: bool = False) -> dict:
        endpoints = {label: actor.observe(endpoint=True) for label, actor in self.actors}
        elapsed_ns = time.monotonic_ns() - self.started_ns
        self._record_sweep(endpoints.values())
        actors = self._actor_reports(endpoints, endpoint_pss=endpoint_pss)
        valid = all(actor.valid for _, actor in self.actors)
        return {
            "phase": self.name,
            "observation_elapsed_ns": elapsed_ns,
            "cpu_quantization_seconds": self._cpu_quantization_seconds(),
            "actors": actors,
            "total": {
                **{metric: _complete_total(actors, metric) for metric in _TOTAL_METRICS},
                **{peak: self.sampled_peaks.get(peak) if valid else None for peak in GROUP_PEAK_METRICS},
                "sweeps": self.sweeps,
                **self.complete_sweeps,
            },
        }


class GroupSampler(_SamplingController[_GroupPhase]):
    """Use one worker to sample each original, unreaped process in turn.

    Counter totals require usable endpoints from every actor. Memory totals
    add each metric across a complete sweep; RSS can count shared pages in
    multiple actors. Each sweep is sequential, so a sampled group peak is the
    largest observed sweep total.
    """

    def __init__(self, processes: Mapping[str, Popen[bytes]], interval: float):
        members = tuple(processes.items())
        if not members or len({id(process) for _, process in members}) != len(members):
            raise ValueError("resource group requires one or more distinct owned processes")
        super().__init__(interval, lambda phase: _GroupPhase(phase, members))

    def end(self, *, endpoint_pss: bool = False) -> dict:
        """Optionally observe Linux PSS after all ordinary endpoint reads."""
        return self._complete().end(endpoint_pss=endpoint_pss)

    def readiness(self) -> dict:
        """Observe memory and cumulative CPU after the caller verifies readiness."""
        return self._new_phase("readiness").readiness()

    def quiet(self, phase: str, seconds: float) -> dict:
        """Observe the service group while the workload sends no requests."""
        self.begin(phase)
        started = time.monotonic_ns()
        time.sleep(seconds)
        elapsed = time.monotonic_ns() - started
        return {"quiet_elapsed_ns": elapsed, **self.end(endpoint_pss=True)}

    @contextmanager
    def measure(self, result: dict, label: str):
        """Retain endpoints outside the workload clock on successful completion."""
        self.begin(label)
        yield
        result["resources"] = self.end(endpoint_pss=True)
