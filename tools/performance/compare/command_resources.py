"""Collect native wait4 usage at the single reap of an owned command.

The kernel can fold waited-for descendants into this record. Its RSS is a
high-water mark, not a measurement of simultaneous process tree residency.
"""

from contextlib import closing
from dataclasses import dataclass
import errno
import math
import os
import select
import subprocess
import time


_EXIT_POLL_SECONDS = .001
FREEBSD_ZERO_RSS = "freebsd-zero-ru_maxrss"
_RSS_BYTES_PER_UNIT = {"Linux": 1024, "Darwin": 1, "FreeBSD": 1024}
_UNAVAILABLE_NOTIFIER = {errno.EACCES, errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EPERM}


@dataclass(frozen=True)
class CommandResources:
    finished_ns: int
    cpu_user_seconds: float
    cpu_system_seconds: float
    peak_resident_bytes: int | None
    exit_observation: str

    def metrics(self):
        return {
            "cpu_user_seconds": self.cpu_user_seconds,
            "cpu_system_seconds": self.cpu_system_seconds,
            "cpu_total_seconds": self.cpu_user_seconds + self.cpu_system_seconds,
            "peak_resident_bytes": self.peak_resident_bytes,
            **({"rss_unavailable": FREEBSD_ZERO_RSS} if self.peak_resident_bytes is None else {}),
        }


def measure_command(harness, sampler, label, argv, *, env, timeout):
    """Time one owned command and observe supporting processes separately."""
    observation = None

    def collect(process, deadline):
        nonlocal observation
        observation = wait_resources(process, deadline)

    sampler.begin(label)
    started = time.monotonic_ns()
    logs = harness.command_logs(label, argv, env=env, timeout=timeout, while_running=collect)
    return logs, {
        "elapsed_ns": observation.finished_ns - started,
        "command_exit_observation": observation.exit_observation,
        "command_resources": observation.metrics(),
        "resources": sampler.end(endpoint_pss=True),
    }


def _remaining(deadline):
    return max(0, deadline - time.monotonic())


def _pidfd_wait(pid, deadline):
    fd = os.pidfd_open(pid)
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        return bool(poll.poll(math.ceil(_remaining(deadline) * 1_000)))
    finally:
        os.close(fd)


def _kqueue_wait(pid, deadline):
    with closing(select.kqueue()) as queue:
        change = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                               flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
        queue.control([change], 0)
        return bool(queue.control(None, 1, _remaining(deadline)))


def _exit_notification(pid, deadline, system):
    """Wait for readiness without reaping; unavailable interfaces fall back to polling."""
    try:
        if system == "Linux" and hasattr(os, "pidfd_open"):
            return "pidfd" if _pidfd_wait(pid, deadline) else None
        if system in ("Darwin", "FreeBSD") and hasattr(select, "kqueue"):
            return "kqueue" if _kqueue_wait(pid, deadline) else None
    except ProcessLookupError:
        # The child can exit between wait4(WNOHANG) and registration.
        return "wait4"
    except OSError as error:
        if error.errno not in _UNAVAILABLE_NOTIFIER:
            raise
    return None


def _reap(process, system, method):
    pid, status, usage = os.wait4(process.pid, os.WNOHANG)
    if pid != process.pid:
        return None
    finished_ns = time.monotonic_ns()
    process.returncode = os.waitstatus_to_exitcode(status)
    peak = usage.ru_maxrss * _RSS_BYTES_PER_UNIT[system]
    if peak == 0 and system == "FreeBSD":
        peak = None
    elif peak <= 0:
        raise ValueError("wait4 did not report a positive command peak RSS")
    return CommandResources(finished_ns, usage.ru_utime, usage.ru_stime, peak, method)


def wait_resources(process, deadline):
    """Reap the original Popen in Harness.command_logs' while_running hook.

    Only the calling owner can wait here. Publish the observed exit code back
    to Popen so the harness's subsequent wait and finalization never reap a
    second time. On timeout the harness retains ownership of the live child
    and applies its existing kill and reap policy.
    """
    if not hasattr(os, "wait4"):
        raise ValueError("per-command wait4 resources require Linux, macOS or FreeBSD")
    system = os.uname().sysname
    if system not in _RSS_BYTES_PER_UNIT:
        raise ValueError("per-command wait4 resources require Linux, macOS or FreeBSD")
    if process.returncode is not None:
        raise ValueError("cannot sample a command that has already been reaped")
    observation = _reap(process, system, "wait4")
    if observation is not None:
        return observation
    if _remaining(deadline):
        method = _exit_notification(process.pid, deadline, system)
        observation = _reap(process, system, method or "wait4")
        if observation is not None:
            return observation
    while remaining := _remaining(deadline):
        time.sleep(min(remaining, _EXIT_POLL_SECONDS))
        observation = _reap(process, system, "poll-wait4")
        if observation is not None:
            return observation
    raise subprocess.TimeoutExpired(process.args, 0)
