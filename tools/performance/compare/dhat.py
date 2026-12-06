"""Measure the selected actors with Valgrind DHAT, outside native timing."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import sys


VERSION = re.compile(rb"valgrind-([0-9]+\.[0-9]+\.[0-9]+(?:[.+-][0-9A-Za-z.+-]+)?)\n?")
EXPORT_SCHEMA = 2
MAX_EXPORT_BYTES = 4 << 20
METRICS = {
    "tb": "allocated_bytes",
    "tbk": "allocation_count",
    "gb": "peak_live_bytes",
    "gbk": "live_blocks_at_peak",
    "eb": "live_bytes_at_exit",
    "ebk": "live_blocks_at_exit",
}


def read_profile(path, *, argv, pid):
    if path.is_symlink() or not path.is_file():
        raise ValueError("DHAT did not create a regular JSON export for the profiled process")
    with path.open("rb") as stream:
        raw = stream.read(MAX_EXPORT_BYTES + 1)
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("DHAT JSON export exceeds the size limit")
    profile = json.loads(raw)
    if (not isinstance(profile, dict) or type(profile.get("dhatFileVersion")) is not int
            or profile["dhatFileVersion"] != EXPORT_SCHEMA or profile.get("mode") != "heap"):
        raise ValueError("expected a DHAT version 2 heap export")
    if (profile.get("cmd") != " ".join(map(os.fspath, argv))
            or type(profile.get("pid")) is not int or profile["pid"] != pid):
        raise ValueError("DHAT export does not identify the profiled actor")
    if not isinstance(points := profile.get("pps"), list):
        raise ValueError("DHAT export has no program-point array")

    # gb and gbk are snapshots taken at one process-wide peak. The per-point
    # maxima (mb and mbk) can occur at different times and cannot be summed.
    totals = dict.fromkeys(METRICS, 0)
    for point in points:
        if not isinstance(point, dict):
            raise ValueError("invalid DHAT program point")
        for key in METRICS:
            value = point.get(key)
            if type(value) is not int or not 0 <= value < 1 << 64:
                raise ValueError(f"invalid DHAT count: {key}")
            totals[key] += value
        if (max(point["gb"], point["eb"]) > point["tb"]
                or max(point["gbk"], point["ebk"]) > point["tbk"]):
            raise ValueError("DHAT live usage exceeds cumulative allocations")
    if totals["eb"] > totals["gb"]:
        raise ValueError("DHAT live bytes at exit exceed the global peak")
    return {name: totals[key] for key, name in METRICS.items()}


@dataclass(frozen=True)
class Profiler:
    launcher: str
    executable: Path
    output: Path
    version: str

    @staticmethod
    def environment(env):
        return {key: value for key, value in env.items() if not key.startswith("VALGRIND_")} | {
            "DEBUGINFOD_URLS": "",
        }

    @classmethod
    def identify(cls, harness, executable, *, cwd, timeout):
        if sys.platform != "linux":
            raise ValueError("DHAT comparison requires a Linux host")
        launcher = shutil.which("env", path=os.defpath)
        if launcher is None:
            raise ValueError("GNU env is required to start Valgrind in the private directory")
        version = harness.command_logs("valgrind-version", [launcher, "-C", cwd, executable, "--version"],
                                       env=cls.environment(harness.env), timeout=timeout)
        with version.stdout.open("rb") as stream:
            raw_version = stream.read(129)
        identified = VERSION.fullmatch(raw_version) if len(raw_version) <= 128 else None
        if identified is None:
            raise ValueError("expected a Valgrind version")
        return cls(launcher, executable, harness.output.resolve(strict=True), identified[1].decode("ascii"))

    def arguments(self, name, actor, *, cwd):
        # Valgrind reads .valgrindrc from cwd and HOME. Both are private.
        template = str(self.output).replace("%", "%%") + f"/{name}-%p.json"
        return [self.launcher, "-C", cwd, self.executable, "--tool=dhat", "--mode=heap",
                "--trace-children=no", "--vgdb=no", f"--dhat-out-file={template}", *actor]

    def collect(self, name, actor, process, *, expected=0):
        if process.poll() != expected:
            raise ValueError("cannot read DHAT results before successful process exit")
        export = self.output / f"{name}-{process.pid}.json"
        return {"raw_json": export.name, **read_profile(export, argv=actor, pid=process.pid)}

    def metadata(self):
        return {"valgrind_version": self.version, "export_schema": EXPORT_SCHEMA}


class ActorProfiles:
    """Profile just the explicitly launched actors in an owned deployment."""

    def __init__(self, profiler, harness):
        self._profiler = profiler
        self._harness = harness
        self._actors = {}

    def start(self, name, argv, *, cwd, env):
        owned = self._harness.start(name, self._profiler.arguments(name, argv, cwd=cwd),
                                    env=self._profiler.environment(env))
        self._actors[name] = argv
        return owned

    def collect(self, owned, *, expected):
        name = owned["row"]["name"]
        return self._profiler.collect(name, self._actors[name], owned["process"], expected=expected)


GROUP_METRICS = ("allocated_bytes", "allocation_count", "largest_actor_peak_live_bytes")


def group_totals(profiles):
    # Lifetime costs are additive; actor highs do not occur simultaneously.
    return {"allocated_bytes": sum(actor["allocated_bytes"] for actor in profiles.values()),
            "allocation_count": sum(actor["allocation_count"] for actor in profiles.values()),
            "largest_actor_peak_live_bytes": max(actor["peak_live_bytes"] for actor in profiles.values())}


def measure(harness, executable, programs, arguments, c_environment, verify_stdout, *, cwd, timeout):
    """Collect one verified heap profile for each standalone implementation."""
    profiler = Profiler.identify(harness, executable, cwd=cwd, timeout=timeout)

    results = {}
    for side in ("c", "rust"):
        actor = [programs[side], *arguments]
        env = profiler.environment(harness.env | (c_environment if side == "c" else {}))
        name = f"dhat-{side}"
        process = None

        def capture(child, _deadline):
            nonlocal process
            process = child

        logs = harness.command_logs(name, profiler.arguments(name, actor, cwd=cwd), env=env,
                                    timeout=timeout, while_running=capture)
        harness.check(name + "-stdout", verify_stdout(logs.stdout))
        results[side] = profiler.collect(name, actor, process)
    return {**profiler.metadata(), "results": results}
