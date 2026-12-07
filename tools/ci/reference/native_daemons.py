"""Compare official C and Rust daemons with native private Unix sockets."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

TOOLS = Path(__file__).resolve().parents[2]
ROOT = TOOLS.parent
REFERENCE = TOOLS / "reference"
sys.path.insert(0, str(TOOLS))
from reference.build_reference import BUILD_ORIGINS, REVISION, TAG
from reference.daemon_compare.pils_contract import DIRECTIONS as PILS_DIRECTIONS, KIND as PILS_KIND, RUST_TARGETS
from reference.policy import published_target
from reference.published_source import file_ref
from rust_build.artifacts import CargoArtifacts


@dataclass(frozen=True)
class Actor:
    manifest: str
    kind: str
    binary: str
    feature: str | None = None


STATISTICS_ACTORS = {
    "rust_service": Actor("apps/gnunet-service-statistics/Cargo.toml", "bin", "gnunet-service-statistics"),
    "rust_statistics": Actor("apps/gnunet-cli/Cargo.toml", "bin", "gnunet-statistics", "statistics"),
}
PILS_ACTORS = {
    role: Actor(f"{owner}/Cargo.toml", kind, binary, "local-key" if role == "rust_client" else None)
    for role, (kind, binary, owner, _, _) in RUST_TARGETS.items()
}


@dataclass(frozen=True)
class Case:
    name: str
    script: str
    kind: str
    actors: dict[str, Actor]
    directions: str | tuple[str, ...]

    def arguments(self, built):
        direction = ["--direction", self.directions] if isinstance(self.directions, str) else []
        return direction + [argument for role, actor in built.items()
                            for argument in ("--" + role.replace("_", "-"), actor["path"])]

    def check(self, receipt, reference_hash, origin, built, *, revision, reference):
        if (receipt["kind"] != self.kind or receipt["status"] != "passed"
                or receipt["reference_build_kind"] != BUILD_ORIGINS[origin]
                or receipt["reference_receipt_sha256"] != reference_hash
                or receipt["source_revision"] != revision
                or any(receipt["upstream"][key] != value for key, value in reference.items())
                or any(receipt["participants"][role] != actor for role, actor in built.items())):
            raise ValueError("native comparison receipt does not match its inputs")
        if isinstance(self.directions, str):
            if receipt["direction"] != self.directions:
                raise ValueError("native listener receipt describes the wrong direction")
        else:
            directions = receipt["directions"]
            if set(directions) != set(self.directions) or any(row["status"] != "passed" for row in directions.values()):
                raise ValueError("native comparison receipt must pass every selected direction")


CASES = (
    Case("statistics-C-to-Rust", "statistics_runtime.py", "statistics-listener-comparison",
         {"rust_service": STATISTICS_ACTORS["rust_service"]}, "C-to-Rust"),
    Case("statistics-Rust-to-C", "statistics_runtime.py", "statistics-listener-comparison",
         {"rust_statistics": STATISTICS_ACTORS["rust_statistics"]}, "Rust-to-C"),
    Case("pils", "pils_daemons.py", PILS_KIND, PILS_ACTORS, tuple(PILS_DIRECTIONS)),
)


def invoke(log, argv, *, stderr=None, cwd=ROOT):
    with log.open("wb") as stream:
        result = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT if stderr is None else stderr)
    if result.returncode != 0:
        print(f"{log}: exit {result.returncode}", file=sys.stderr)
    return result.returncode == 0


def python(script, *args):
    return [sys.executable, "-B", REFERENCE / script, *args]


def build_actor(actor, directory, target_dir, host_target, jobs):
    directory.mkdir()
    manifest = ROOT / actor.manifest
    log, errors = directory / "cargo.jsonl", directory / "cargo.stderr"
    argv = ["cargo", "build", "--locked", "--jobs", str(jobs), "--message-format=json",
            "--manifest-path", str(manifest), "--" + actor.kind, actor.binary,
            "--target", host_target, "--target-dir", str(target_dir)]
    if actor.feature is not None:
        argv += ["--no-default-features", "--features", actor.feature]
    with errors.open("wb") as error_stream:
        succeeded = invoke(log, argv, stderr=error_stream)
    if not succeeded:
        return None
    binary = CargoArtifacts(log.read_bytes()).isolated_executable(actor.kind, actor.binary, manifest)
    if binary.is_symlink() or not binary.resolve(strict=True).is_relative_to(target_dir):
        raise ValueError(f"native binary is outside the private Cargo target: {binary}")
    return file_ref(binary.resolve(strict=True))


def retain_build(source, output):
    for pattern in ("*.log", "*-result.json", "build/meson-logs/meson-log.txt", "publication/signature.log"):
        for path in sorted(source.glob(pattern)):
            shutil.copy2(path, output / path.name)


def official_build(origin, work, output, deps, tools, jobs):
    output.mkdir()
    if origin == "pinned":
        source_flag, source_path = "--source", work / "source"
        ready = invoke(output / "source.log", python("checkout.py", "--submodules", source_path))
    elif origin == "published":
        source_flag, source_path = "--published-inputs", work / "publication"
        ready = invoke(output / "source.log", ["sh", Path(__file__).with_name("fetch-publication.sh"), source_path])
    else:
        raise ValueError(f"unknown official source origin: {origin}")
    if not ready:
        return None
    build = work / origin / "build"
    try:
        succeeded = invoke(output / "build.log", python(
            "build_reference.py", source_flag, source_path, "--with-pils", "--output", build,
            "--prefix", build.parent / "prefix", "--deps-prefix", deps / "prefix",
            "--meson", tools[0], "--ninja", tools[1], "--jobs", str(jobs),
        ))
    finally:
        retain_build(build, output)
    return build / "build-result.json" if succeeded else None


def retain_comparison(source, output):
    suffixes = {".json", ".jsonl", ".log", ".txt", ".stdout", ".stderr", ".conf"}
    for path in source.rglob("*"):
        if path.suffix in suffixes and not path.is_symlink() and path.is_file():
            destination = output / path.relative_to(source)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)


def compare(output, work, references, actors, report):
    """Keep every origin/direction outcome, even when a counterpart fails."""
    outcomes = report["comparisons"]
    for origin, reference in references.items():
        outcomes[origin] = {}
        for case in CASES:
            built = {role: actors.get(actor) for role, actor in case.actors.items()}
            if reference is None or any(actor is None for actor in built.values()):
                missing = "official build" if reference is None else "Rust build"
                outcomes[origin][case.name] = {"status": "not-run", "missing": missing}
                continue
            directory = Path(origin) / case.name
            result_dir = work / "comparisons" / directory
            log = result_dir.with_suffix(".log")
            result = result_dir / "result.json"
            row = outcomes[origin][case.name] = {"status": "failed"}
            try:
                log.parent.mkdir(parents=True, exist_ok=True)
                reference_hash = file_ref(reference)["sha256"]
                succeeded = invoke(log, python(
                    case.script, "--reference", reference, "--expect-origin", origin,
                    *case.arguments(built), "--output", result_dir,
                ), cwd=work)
                if succeeded:
                    receipt = json.loads(result.read_text(encoding="utf-8"))
                    case.check(receipt, reference_hash, origin, built, revision=report["source_revision"],
                               reference=report["reference"][origin])
                    row["status"] = "passed"
                    row["directions"] = [case.directions] if isinstance(case.directions, str) else case.directions
            except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
                row["failure"] = f"{type(error).__name__}: {error}"
            if row["status"] == "failed":
                try:
                    if log.is_file():
                        retained_log = directory.with_suffix(".log")
                        shutil.copy2(log, output / retained_log)
                        row["log"] = str(retained_log)
                    retain_comparison(result_dir, output / directory)
                except OSError as error:
                    row["diagnostics_error"] = str(error)
                if (output / directory / result.name).is_file():
                    row["result"] = str(directory / result.name)
    return all(row["status"] == "passed" for rows in outcomes.values() for row in rows.values())


def qualify(output, *, include_published, host_target, jobs, meson=None, ninja=None):
    host = {"system": platform.system(), "machine": platform.machine(), "release": platform.release()}
    if host["system"] not in {"Darwin", "FreeBSD"}:
        raise ValueError("native reference CI runs on macOS or FreeBSD")
    if not 1 <= jobs <= 4 or (meson is None) != (ninja is None):
        raise ValueError("choose one to four jobs and supply both Meson and Ninja or neither")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    origins = ("pinned", "published") if include_published else ("pinned",)
    report = {"schema": 1, "kind": "native-daemon-comparisons", "status": "failed", "host": host,
              "rust_target": host_target, "source_revision": None, "comparisons": {}}
    actors, references = {}, dict.fromkeys(origins)
    try:
        report["reference"] = {"pinned": {"tag": TAG, "revision": REVISION}}
        if include_published:
            report["reference"]["published"] = {"version": published_target().version}
        report["source_revision"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        lockfile = file_ref(ROOT / "Cargo.lock")
        compiler = output / "rustc.txt"
        if not invoke(compiler, ["rustc", "-vV"]):
            raise ValueError("could not determine the Rust compiler identity")
        info = compiler.read_text(encoding="utf-8").splitlines()
        targets = [line.removeprefix("host: ") for line in info if line.startswith("host: ")]
        if targets != [host_target]:
            raise ValueError(f"Rust compiler reports {targets}, expected {host_target}")
        with TemporaryDirectory(prefix="gnunet-native-reference-") as temporary:
            work = Path(temporary).resolve()
            build_errors = {}
            rust_builds = dict.fromkeys(actor for case in CASES for actor in case.actors.values())
            for actor in rust_builds:
                try:
                    actors[actor] = build_actor(actor, output / ("build-" + actor.binary), work / "target",
                                                host_target, jobs)
                except (OSError, KeyError, TypeError, ValueError) as error:
                    build_errors[actor.binary] = f"{type(error).__name__}: {error}"
            if build_errors:
                report["rust_errors"] = build_errors
            deps = work / "dependencies"
            dep_logs = output / "dependencies"
            dep_logs.mkdir()
            tools = (meson, ninja) if meson is not None else (deps / "venv/bin/meson", deps / "venv/bin/ninja")
            flags = ["--meson", meson, "--ninja", ninja] if meson is not None else []
            try:
                ready = invoke(dep_logs / "bootstrap.log", python(
                    "bootstrap_dependencies.py", "--output", deps, "--jobs", str(jobs), *flags,
                ))
            finally:
                retain_build(deps, dep_logs)
            for origin in origins:
                if ready:
                    try:
                        references[origin] = official_build(origin, work, output / origin, deps, tools, jobs)
                    except (OSError, ValueError, subprocess.SubprocessError) as error:
                        report.setdefault("official_errors", {})[origin] = f"{type(error).__name__}: {error}"
            if file_ref(ROOT / "Cargo.lock") != lockfile:
                raise ValueError("the workspace lockfile changed during native builds")
            # Keep process-generated files such as FreeBSD core dumps in the
            # private build tree, outside the checkout bound to the receipt.
            if compare(output, work, references, actors, report):
                report["status"] = "passed"
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        report["failure"] = f"{type(error).__name__}: {error}"
        print(report["failure"], file=sys.stderr)
    finally:
        (output / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report["status"] == "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--host", required=True, help="expected native Rust host from the CI inventory")
    parser.add_argument("--meson", type=Path)
    parser.add_argument("--ninja", type=Path)
    parser.add_argument("--include-published", action="store_true")
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    try:
        return 0 if qualify(args.output, include_published=args.include_published,
                            host_target=args.host, jobs=args.jobs, meson=args.meson, ninja=args.ninja) else 1
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
