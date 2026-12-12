"""Measure matched one-shot CLI commands with an explicitly selected Hyperfine."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import math
import os
import platform
from pathlib import Path
import re
import shlex
from statistics import mean, median
from typing import NamedTuple, TYPE_CHECKING

from command_resources import FREEBSD_ZERO_RSS

if TYPE_CHECKING:
    from daemon_compare.processes import Harness


WALL = "time_wall_clock"
CPU_METRICS = ("time_cpu", "time_user", "time_system")
RSS = "memory_peak_resident"
METRICS = (WALL, *CPU_METRICS, RSS)
VERSION = re.compile(rb"hyperfine (2\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)\n?")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_EXPORT_BYTES = 4 << 20


class Command(NamedTuple):
    argv: tuple[str, ...]
    environment: dict[str, str]


def _number(value, field):
    try:
        if type(value) in (int, float) and value >= 0 and math.isfinite(value):
            return value
    except OverflowError:
        pass
    raise ValueError(f"invalid Hyperfine number: {field}")


def _samples(value, runs, field):
    if not isinstance(value, list) or len(value) != runs:
        raise ValueError(f"unexpected Hyperfine sample count: {field}")
    return value


def _successful_exit(value):
    if type(value) is not int or value != 0:
        raise ValueError("Hyperfine measured a nonzero or invalid exit status")


def _quantity(measurement, metric, unit):
    entry = measurement.get(metric)
    if not isinstance(entry, dict) or entry.get("unit") != unit:
        raise ValueError(f"invalid Hyperfine metric or unit: {metric}")
    return _number(entry.get("value"), metric)


def _resident_peaks(samples, runs):
    if any(value != int(value) for value in samples):
        raise ValueError("Hyperfine reported a fractional peak RSS in bytes")
    if 0 in samples:
        if platform.system() == "FreeBSD" and len(samples) == runs:
            return None, None, FREEBSD_ZERO_RSS
        raise ValueError("Hyperfine did not report a positive command peak RSS")
    if len(samples) != runs:
        return None, None, None
    peaks = list(map(int, samples))
    return median(peaks), max(peaks), None


def _measurements(row, runs):
    values = {metric: [] for metric in METRICS}
    for measurement in _samples(row.get("measurements"), runs, "measurements"):
        if not isinstance(measurement, dict):
            raise ValueError("invalid Hyperfine measurement")
        _successful_exit(measurement.get("exit_code"))
        for metric in METRICS:
            if metric == RSS and metric not in measurement:
                continue
            value = _quantity(measurement, metric, "byte" if metric == RSS else "second")
            if metric == WALL and value == 0:
                raise ValueError("Hyperfine did not report a positive wall time")
            values[metric].append(value)
    cpu = tuple(mean(values[metric]) for metric in CPU_METRICS)
    return values[WALL], cpu, _resident_peaks(values[RSS], runs)


def _report(raw, pairs, runs):
    if not isinstance(raw, dict):
        raise ValueError("invalid Hyperfine export")
    schema = raw.get("schema_version")
    if type(schema) is not int or schema != 2:
        raise ValueError("unexpected Hyperfine export schema")
    rows = _samples(raw.get("results"), len(pairs), "results")
    result = {}
    for (label, command), row in zip(pairs.items(), rows, strict=True):
        if not isinstance(row, dict) or row.get("name") != label:
            raise ValueError(f"unexpected Hyperfine command group: expected {label}")
        if row.get("command") != shlex.join(command.argv):
            raise ValueError(f"unexpected Hyperfine command for {label}")
        if row.get("environment", {}) != command.environment:
            raise ValueError(f"unexpected Hyperfine environment for {label}")
        wall, cpu, (median_peak, max_peak, unavailable) = _measurements(row, runs)
        result[label] = {
            "wall_seconds": {"mean": mean(wall), "median": _number(median(wall), WALL),
                             "min": min(wall), "max": max(wall)},
            "cpu_seconds_mean": dict(zip(("total", "user", "system"), cpu, strict=True)),
            "peak_resident_bytes_median": median_peak,
            "peak_resident_bytes_max": max_peak,
        }
        if unavailable:
            result[label]["rss_unavailable"] = unavailable
    return result


def commands(programs, arguments, c_environment, order):
    """Apply the staged loader environment only to the official executable."""
    args = tuple(map(str, arguments))
    return {side: Command((str(programs[side]), *args), dict(c_environment) if side == "c" else {})
            for side in order}


def exact_stdout(expected):
    def verify(path):
        with path.open("rb") as stream:
            return stream.read(len(expected) + 1) == expected

    return verify


def measure(harness: Harness, executable: Path, pairs: dict[str, Command], verify_stdout, *,
            output: Path, runs: int, warmup: int, timeout: float, stdin: Path | None = None,
            on_verified_stdout: Callable[[Path], None] | None = None) -> dict:
    """Verify stdout before and after grouped runs; retain the raw Hyperfine export."""
    if os.name != "posix":
        raise ValueError("Hyperfine CLI comparison requires a POSIX host")
    if type(runs) is not int or runs < 1 or type(warmup) is not int or warmup < 0:
        raise ValueError("Hyperfine runs must be positive and warmup must be nonnegative")
    if _number(timeout, "timeout") == 0:
        raise ValueError("Hyperfine timeout must be positive")
    if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError("select Hyperfine with an absolute path to an executable file")
    if len(pairs) != 2:
        raise ValueError("Hyperfine CLI comparison requires two named command groups")
    groups = []
    for label, (argv, environment) in pairs.items():
        if not label or "\x00" in label or not argv or not Path(argv[0]).is_absolute():
            raise ValueError("CLI benchmark groups need a name and an absolute executable path")
        if any("\x00" in arg for arg in argv):
            raise ValueError("CLI benchmark command contains a NUL byte")
        if any(not ENV_NAME.fullmatch(key) or "\x00" in value for key, value in environment.items()):
            raise ValueError("CLI benchmark environment contains an invalid assignment")
        # Hyperfine parses both argument and assignment lists as shell words,
        # then sets the environment on the same direct executable it measures.
        env = shlex.join(f"{key}={value}" for key, value in sorted(environment.items()))
        groups.extend((f"--command-name={label}", f"--env={env}", shlex.join(argv)))

    root = harness.output.resolve(strict=True)
    output = output.parent.resolve(strict=True) / output.name
    if not output.is_relative_to(root) or output.exists() or output.is_symlink():
        raise ValueError("Hyperfine export must be a fresh file under the harness output")
    if stdin is not None:
        stdin = stdin.resolve(strict=True)
        if not stdin.is_relative_to(root) or not stdin.is_file():
            raise ValueError("benchmark stdin must be a regular file under the harness output")

    identified = VERSION.fullmatch(harness.command("hyperfine-version", [executable, "--version"], timeout=timeout))
    if identified is None:
        raise ValueError("Hyperfine 2.x is required for direct per-command environments")

    def verify(phase):
        for index, (label, (argv, environment)) in enumerate(pairs.items(), 1):
            name = f"hyperfine-{phase}-{index}"
            logs = harness.command_logs(name, argv, timeout=timeout, env=harness.env | environment, stdin=stdin)
            verify_output = verify_stdout[label] if isinstance(verify_stdout, Mapping) else verify_stdout
            harness.check(name + "-stdout", verify_output(logs.stdout))
            if on_verified_stdout is not None:
                on_verified_stdout(logs.stdout)

    verify("before")
    argv = [executable, "--shell=none", "--output=pipe", "--style=basic",
            f"--runs={runs}", f"--warmup={warmup}", f"--export-json={output}"]
    # JSON still includes peak RSS when collected; selecting it would make it mandatory.
    argv.append("--metrics=time")
    if stdin is not None:
        argv.append(f"--input={stdin}")
    harness.command_logs("hyperfine-cli", [*argv, *groups], timeout=timeout)
    verify("after")
    if output.is_symlink() or not output.is_file():
        raise ValueError("Hyperfine did not create a regular JSON export")
    with output.open("rb") as stream:
        raw = stream.read(MAX_EXPORT_BYTES + 1)
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Hyperfine JSON export exceeds the size limit")
    return {
        "hyperfine_version": identified[1].decode("ascii"),
        "export_schema": 2,
        "raw_json": output.relative_to(root).as_posix(),
        "group_order": list(pairs),
        "runs": runs,
        "warmup": warmup,
        "results": _report(json.loads(raw), pairs, runs),
    }
