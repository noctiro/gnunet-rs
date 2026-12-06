"""Bounded, direct resource observations for one original unreaped child.

The caller retains the exact Popen returned by its owned launcher and guarantees
one controller thread, no concurrent poll/wait/reap, no PID/returncode mutation,
and ordinary waitable children (no SIGCHLD=SIG_IGN/SA_NOCLDWAIT). This module never
polls, waits, signals, reaps, discovers another PID, or executes a subprocess.

CPU and page fault counters exclude child processes. Linux context switches
cover the thread group leader; storage I/O may include waited-for children.
Samples are sequential kernel observations, not an atomic snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import cache
import os
import subprocess
import sys
import time
from typing import Any, Callable

_U64 = (1 << 64) - 1
_READ_LIMIT = 64 * 1024
_PID_MAX = (1 << 31) - 1
_LINUX_SOURCE = "linux-proc-stat-status-v1"
_LINUX_START_UNIT = "linux-starttime-clock-ticks"
_FREEBSD_SOURCE = "freebsd-psutil-oneshot-v1"
PAGE_FAULT_FIELDS = ("minor_page_faults", "major_page_faults")
_LINUX_SWITCH_FIELDS = {b"voluntary_ctxt_switches": "leader_voluntary_context_switches",
                        b"nonvoluntary_ctxt_switches": "leader_involuntary_context_switches"}
_LINUX_STORAGE_FIELDS = {b"read_bytes": "storage_read_bytes", b"write_bytes": "storage_write_bytes"}
_LINUX_STATUS_FIELDS = frozenset((b"Pid", b"VmRSS", b"VmHWM", *_LINUX_SWITCH_FIELDS))
CONTEXT_SWITCH_FIELDS = tuple(_LINUX_SWITCH_FIELDS.values())
STORAGE_IO_FIELDS = tuple(_LINUX_STORAGE_FIELDS.values())
COUNTER_FIELDS = (*PAGE_FAULT_FIELDS, *CONTEXT_SWITCH_FIELDS, *STORAGE_IO_FIELDS)
_METRICS = (
    "cpu_user_ns", "cpu_system_ns", "rss_current_bytes", "rss_peak_bytes",
    "physical_footprint_current_bytes", *PAGE_FAULT_FIELDS, *CONTEXT_SWITCH_FIELDS,
)


@dataclass(frozen=True)
class Reason:
    scope: str
    code: str
    errno: int | None = None
    detail: str | None = None


class SamplingRefused(ValueError):
    """A local owner precondition failed; no replacement PID is sampled."""

    def __init__(self, reason: Reason):
        self.reason = reason
        super().__init__(f"{reason.scope}: {reason.code}")


@cache
def _clock_ticks():
    ticks = os.sysconf("SC_CLK_TCK")
    if type(ticks) is not int or not 0 < ticks <= (1 << 31) - 1:
        raise ValueError("SC_CLK_TCK is not a positive bounded rate")
    return ticks


def linux_cpu_ticks():
    """Return the resolution used for Linux procfs CPU counters, when available."""
    if sys.platform == "linux":
        try:
            return _clock_ticks()
        except (OSError, ValueError):
            pass
    return None


@dataclass(frozen=True)
class Sample:
    pid: int
    platform: str
    source: str
    observed_monotonic_ns: int
    cpu_user_ns: int | None
    cpu_system_ns: int | None
    rss_current_bytes: int | None
    rss_peak_bytes: int | None
    physical_footprint_current_bytes: int | None
    process_start_marker: int | None
    process_start_marker_unit: str | None
    process_exited_observed: bool | None
    reasons: tuple[Reason, ...]
    minor_page_faults: int | None = None
    major_page_faults: int | None = None
    leader_voluntary_context_switches: int | None = None
    leader_involuntary_context_switches: int | None = None
    storage_read_bytes: int | None = None
    storage_write_bytes: int | None = None


def _owned(process: subprocess.Popen[bytes], pid: int | None = None) -> int:
    if not isinstance(process, subprocess.Popen):
        raise SamplingRefused(Reason("owner", "original-popen-required"))
    if process.returncode is not None:
        raise SamplingRefused(Reason("owner", "already-reaped-or-observed-exited"))
    actual = process.pid
    if type(actual) is not int or not 0 < actual <= _PID_MAX:
        raise SamplingRefused(Reason("owner", "invalid-owned-pid"))
    if pid is not None and actual != pid:
        raise SamplingRefused(Reason("owner", "original-pid-changed"))
    return actual


def _number(raw: bytes) -> int:
    if not raw or len(raw) > 20 or any(c < 48 or c > 57 for c in raw):
        raise ValueError("invalid bounded unsigned decimal")
    value = int(raw)
    if value > _U64:
        raise ValueError("unsigned counter out of range")
    return value


def _scaled(value: int, numerator: int, denominator: int) -> int:
    if not 0 <= value <= _U64 or numerator <= 0 or denominator <= 0:
        raise ValueError("invalid counter scale")
    # Python's intermediate does not overflow; the published integer is bounded.
    result = value * numerator // denominator
    if result > _U64:
        raise ValueError("scaled counter out of range")
    return result


def _read(path: str) -> bytes:
    with open(path, "rb", buffering=0) as source:
        output = bytearray()
        while len(output) <= _READ_LIMIT:
            chunk = source.read(min(4096, _READ_LIMIT + 1 - len(output)))
            if not chunk:
                return bytes(output)
            output.extend(chunk)
        raise ValueError("proc source exceeds fixed 64KiB limit")


def _failure(scope: str, error: OSError | ValueError) -> Reason:
    return Reason(scope, "os-error" if isinstance(error, OSError) else "invalid-source",
                  error.errno if isinstance(error, OSError) else None,
                  str(error)[:256])


@dataclass(frozen=True, slots=True)
class _LinuxStat:
    start: int
    exited: bool
    user_ticks: bytes
    system_ticks: bytes
    minor_page_faults: bytes
    major_page_faults: bytes


def _linux_stat(pid: int) -> _LinuxStat:
    raw = _read(f"/proc/{pid}/stat")
    # comm is enclosed in parentheses but may itself contain spaces and ')'.
    left, right = raw.find(b"("), raw.rfind(b")")
    if left < 1 or right <= left or raw[:left].strip() != str(pid).encode("ascii"):
        raise ValueError("stat PID/comm boundary does not match original child")
    fields = raw[right + 1:].split()
    if not 22 <= len(fields) <= 128 or len(fields[0]) != 1:
        raise ValueError("stat field count/state invalid")
    # fields[0] is public field 3 (state). Fields 10 and 12 are process
    # faults; fields 11 and 13 would include waited-for children instead.
    return _LinuxStat(start=_number(fields[19]), exited=fields[0] in (b"Z", b"X", b"x"),
                      user_ticks=fields[11], system_ticks=fields[12],
                      minor_page_faults=fields[7], major_page_faults=fields[9])


def _selected_fields(raw: bytes, keys) -> dict[bytes, bytes]:
    selected = {}
    for line in raw.splitlines():
        key, colon, value = line.partition(b":")
        if colon and key in keys:
            if key in selected:
                raise ValueError("duplicate selected proc field")
            selected[key] = value.strip()
    return selected


def _unsigned_counters(selected, fields, values, reasons) -> None:
    for key, field in fields.items():
        if key not in selected:
            reasons.append(Reason(field, "kernel-field-unavailable"))
            continue
        try:
            values[field] = _number(selected[key])
        except ValueError as error:
            reasons.append(_failure(field, error))


def _linux_storage_io(pid: int, values, reasons) -> None:
    scope = "linux-storage-io"
    if values.get("process_exited_observed") is not False:
        reasons.append(Reason(scope, "live-linux-endpoint-required"))
        return
    try:
        selected = _selected_fields(_read(f"/proc/{pid}/io"), _LINUX_STORAGE_FIELDS)
        after = _linux_stat(pid)
        if after.exited or after.start != values["process_start_marker"]:
            reasons.append(Reason(scope, "endpoint-identity-changed"))
            return
        _unsigned_counters(selected, _LINUX_STORAGE_FIELDS, values, reasons)
    except PermissionError as error:
        reasons.append(Reason(scope, "permission-denied", error.errno))
    except (OSError, ValueError) as error:
        reasons.append(_failure(scope, error))


def _linux(pid: int, *, storage_io: bool) -> tuple[dict[str, Any], list[Reason]]:
    values: dict[str, Any] = {}
    reasons: list[Reason] = []
    try:
        stat = _linux_stat(pid)
        values.update(process_start_marker=stat.start,
                      process_start_marker_unit=_LINUX_START_UNIT,
                      process_exited_observed=stat.exited)
        for field in PAGE_FAULT_FIELDS:
            try:
                values[field] = _number(getattr(stat, field))
            except ValueError as error:
                reasons.append(_failure(field, error))
        ticks = _clock_ticks()
        values.update(cpu_user_ns=_scaled(_number(stat.user_ticks), 1_000_000_000, ticks),
                      cpu_system_ns=_scaled(_number(stat.system_ticks), 1_000_000_000, ticks))
    except (OSError, ValueError) as error:
        reasons.append(_failure("linux-stat", error))
    try:
        selected = _selected_fields(_read(f"/proc/{pid}/status"), _LINUX_STATUS_FIELDS)
        if _number(selected.get(b"Pid", b"")) != pid:
            raise ValueError("status PID does not match original child")
        _unsigned_counters(selected, _LINUX_SWITCH_FIELDS, values, reasons)
        for key, metric in ((b"VmRSS", "rss_current_bytes"),
                            (b"VmHWM", "rss_peak_bytes")):
            if key not in selected:
                reasons.append(Reason(metric, "kernel-field-unavailable"))
                continue
            parts = selected[key].split()
            if len(parts) != 2 or parts[1] != b"kB":
                raise ValueError("status memory field has unexpected unit")
            values[metric] = _scaled(_number(parts[0]), 1024, 1)
    except (OSError, ValueError) as error:
        reasons.append(_failure("linux-status", error))
    if storage_io:
        _linux_storage_io(pid, values, reasons)
    reasons.extend((Reason("rss", "kernel-asynchronous-accounting",
                           detail="VmRSS/VmHWM are kernel-reported approximate values; VmHWM covers process history, not this benchmark interval."),
                    Reason("physical_footprint_current_bytes", "not-provided-by-selected-linux-api")))
    return values, reasons


def _linux_pss(pid: int) -> int | None:
    pss = None
    for line in _read(f"/proc/{pid}/smaps_rollup").splitlines():
        key, colon, value = line.partition(b":")
        if not colon or key != b"Pss":
            continue
        if pss is not None:
            raise ValueError("duplicate smaps_rollup Pss field")
        parts = value.split()
        if len(parts) != 2 or parts[1] != b"kB":
            raise ValueError("smaps_rollup Pss has unexpected unit")
        pss = _scaled(_number(parts[0]), 1024, 1)
    return pss


def sample_pss(process: subprocess.Popen[bytes], endpoint: Sample) -> int | Reason:
    """Read Linux PSS for the live child identified by a final sample.

    The caller keeps the original process unreaped as in sample(). The kernel
    walks its mappings, so call outside timed work and periodic sampling.
    """
    scope = "pss_current_bytes"
    if sys.platform != "linux":
        return Reason(scope, "unsupported-platform")
    if (endpoint.platform != "linux" or endpoint.source != _LINUX_SOURCE
            or endpoint.process_start_marker_unit != _LINUX_START_UNIT
            or endpoint.process_start_marker is None or endpoint.process_exited_observed is not False):
        return Reason(scope, "live-linux-endpoint-required")
    try:
        pid = _owned(process, endpoint.pid)
        before = _linux_stat(pid)
        if before.exited or before.start != endpoint.process_start_marker:
            return Reason(scope, "endpoint-identity-changed")
        pss = _linux_pss(pid)
        after = _linux_stat(pid)
        _owned(process, pid)
        if after.exited or after.start != before.start:
            return Reason(scope, "endpoint-identity-changed")
    except SamplingRefused as error:
        return Reason(scope, error.reason.code)
    except PermissionError as error:
        return Reason(scope, "permission-denied", error.errno)
    except FileNotFoundError as error:
        return Reason(scope, "proc-entry-unavailable", error.errno)
    except (OSError, ValueError) as error:
        return _failure(scope, error)
    return Reason(scope, "kernel-field-unavailable") if pss is None else pss


def _darwin_timebase(ctypes) -> tuple[int, int] | Reason:
    class Timebase(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

    try:
        if ctypes.sizeof(Timebase) != 8:
            raise ValueError("selected Mach timebase ABI size mismatch")
        system = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        timebase_fn = system.mach_timebase_info
        timebase_fn.argtypes = [ctypes.POINTER(Timebase)]
        timebase_fn.restype = ctypes.c_int
        scale = Timebase()
        result = timebase_fn(ctypes.byref(scale))
        if result != 0:
            return Reason("darwin-cpu", "mach-timebase-failed", detail=f"kern_return_t={result}")
        if scale.numer == 0 or scale.denom == 0:
            return Reason("darwin-cpu", "invalid-mach-timebase")
        return scale.numer, scale.denom
    except (OSError, AttributeError, ValueError) as error:
        return Reason("darwin-cpu", "binding-or-value-unavailable",
                      getattr(error, "errno", None), str(error)[:256])


@cache
def _darwin_reader() -> Callable[[int, list[Reason]], dict[str, Any]] | Reason:
    # Resolve the fixed system ABI on the first owned observation, before the
    # periodic worker starts. Neither the cache nor its callbacks retain a PID.
    import ctypes

    class RUsageInfoV0(ctypes.Structure):
        _fields_ = [("ri_uuid", ctypes.c_uint8 * 16)] + [
            (field, ctypes.c_uint64) for field in (
                "ri_user_time", "ri_system_time", "ri_pkg_idle_wkups",
                "ri_interrupt_wkups", "ri_pageins", "ri_wired_size",
                "ri_resident_size", "ri_phys_footprint",
                "ri_proc_start_abstime", "ri_proc_exit_abstime")]

    try:
        if ctypes.sizeof(RUsageInfoV0) != 96:
            raise ValueError("selected libproc rusage ABI size mismatch")
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        usage_fn = libproc.proc_pid_rusage
        usage_pointer = ctypes.POINTER(ctypes.c_void_p)
        usage_fn.argtypes = [ctypes.c_int, ctypes.c_int, usage_pointer]
        usage_fn.restype = ctypes.c_int
    except (OSError, AttributeError, ValueError) as error:
        return Reason("darwin-rusage", "binding-or-value-unavailable",
                      getattr(error, "errno", None), str(error)[:256])

    timebase = _darwin_timebase(ctypes)

    def read(pid: int, reasons: list[Reason]) -> dict[str, Any]:
        usage = RUsageInfoV0()
        ctypes.set_errno(0)
        # Public typedef rusage_info_t is void*: this is the documented
        # (rusage_info_t *)&usage call shape, not a separately allocated void*.
        if usage_fn(pid, 0, ctypes.cast(ctypes.byref(usage), usage_pointer)) != 0:
            reasons.append(Reason("darwin-rusage", "proc-pid-rusage-failed",
                                  ctypes.get_errno(), "No replacement process or weaker source was sampled."))
            return {}
        values = dict(rss_current_bytes=usage.ri_resident_size,
                      physical_footprint_current_bytes=usage.ri_phys_footprint,
                      process_start_marker=usage.ri_proc_start_abstime,
                      process_start_marker_unit="darwin-mach-absolute-time",
                      process_exited_observed=usage.ri_proc_exit_abstime != 0)
        if isinstance(timebase, Reason):
            reasons.append(timebase)
        else:
            try:
                # XNU fills these from recount/task_power Mach-time counters;
                # unlike commonly 1:1 Intel, Apple Silicon need not use ns.
                values["cpu_user_ns"] = _scaled(usage.ri_user_time, *timebase)
                values["cpu_system_ns"] = _scaled(usage.ri_system_time, *timebase)
            except ValueError as error:
                reasons.append(Reason("darwin-cpu", "binding-or-value-unavailable", detail=str(error)))
        return values

    return read


def _darwin(pid: int) -> tuple[dict[str, Any], list[Reason]]:
    reasons = [Reason("rss_peak_bytes", "not-provided-by-rusage-info-v0",
                      detail="Physical-footprint high water is not peak RSS and is not substituted.")]
    reader = _darwin_reader()
    if isinstance(reader, Reason):
        return {}, [*reasons, reader]
    return reader(pid, reasons), reasons


def _seconds_ns(seconds: float) -> int:
    if type(seconds) not in (float, int) or not 0 <= seconds <= _U64 / 1_000_000_000:
        raise ValueError("invalid seconds counter")
    # Scale whole seconds as an integer so the floating point conversion does
    # not discard additional precision for an epoch timestamp.
    whole = int(seconds)
    return _scaled(whole * 1_000_000_000 + round((seconds - whole) * 1_000_000_000), 1, 1)


def _freebsd(pid: int) -> tuple[dict[str, Any], list[Reason]]:
    # psutil's FreeBSD oneshot groups same-process reads of kinfo_proc without
    # depending on its target-specific struct layout or launching a command.
    try:
        import psutil
    except ImportError as error:
        return {}, [Reason("platform", "freebsd-psutil-unavailable", detail=str(error)[:256])]

    try:
        process = psutil.Process(pid)
        with process.oneshot():
            cpu = process.cpu_times()
            rss = process.memory_info().rss
            started = _seconds_ns(process.create_time())
            exited = process.status() in (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD)
        if type(rss) is not int or not 0 <= rss <= _U64:
            raise ValueError("invalid resident bytes counter")
        return {
            "cpu_user_ns": _seconds_ns(cpu.user),
            "cpu_system_ns": _seconds_ns(cpu.system),
            "rss_current_bytes": rss,
            "process_start_marker": started,
            "process_start_marker_unit": "freebsd-epoch-ns",
            "process_exited_observed": exited,
        }, [Reason(field, "not-provided-by-selected-freebsd-api")
            for field in ("rss_peak_bytes", "physical_footprint_current_bytes")]
    except psutil.Error as error:
        return {}, [Reason("freebsd-kinfo-proc", "process-observation-failed", detail=str(error)[:256])]
    except (OSError, ValueError) as error:
        return {}, [_failure("freebsd-kinfo-proc", error)]


def sample(process: subprocess.Popen[bytes], *, storage_io: bool = False) -> Sample:
    """Observe only this original unreaped child, never consuming its wait.

    The owner must not reap or mutate the child during this synchronous call.
    SamplingRefused is a local precondition failure; OS/provider unavailability
    instead returns typed reasons and None fields. Zero is retained only when
    the selected OS field actually reported zero. Request storage I/O only at
    phase endpoints, where the extra Linux procfs reads are outside timed work.
    """
    pid = _owned(process)
    started = time.monotonic_ns()
    _owned(process, pid)
    if sys.platform == "linux":
        source = _LINUX_SOURCE
        values, reasons = _linux(pid, storage_io=storage_io)
    elif sys.platform == "darwin":
        source = "darwin-rusage-info-v0-mach-time-v1"
        values, reasons = _darwin(pid)
    elif sys.platform.startswith("freebsd"):
        source = _FREEBSD_SOURCE
        values, reasons = _freebsd(pid)
    else:
        source = "unsupported-platform"
        values, reasons = {}, [Reason("platform", "unsupported-platform")]
    _owned(process, pid)
    for field in (*_METRICS, *(STORAGE_IO_FIELDS if storage_io else ())):
        if field not in values and not any(r.scope == field for r in reasons):
            reasons.append(Reason(field, "selected-observation-unavailable"))
    return Sample(pid=pid, platform=sys.platform, source=source,
                  observed_monotonic_ns=started,
                  cpu_user_ns=values.get("cpu_user_ns"),
                  cpu_system_ns=values.get("cpu_system_ns"),
                  rss_current_bytes=values.get("rss_current_bytes"),
                  rss_peak_bytes=values.get("rss_peak_bytes"),
                  physical_footprint_current_bytes=values.get("physical_footprint_current_bytes"),
                  process_start_marker=values.get("process_start_marker"),
                  process_start_marker_unit=values.get("process_start_marker_unit"),
                  process_exited_observed=values.get("process_exited_observed"),
                  reasons=tuple(reasons),
                  **{field: values.get(field) for field in COUNTER_FIELDS})
