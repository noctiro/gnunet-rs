"""Build the benchmark reference and run one suite as the FreeBSD guest user."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from commands import CI, TOOLS
from matrix import WORKLOADS, portable_suites
from run_suite import run_and_summarize


REFERENCE = TOOLS / "reference"


def build_reference(directory, options, jobs):
    env = dict(os.environ)
    for name, flag in (("CPPFLAGS", "-I/usr/local/include"), ("LDFLAGS", "-L/usr/local/lib")):
        env[name] = " ".join(filter(None, (flag, env.get(name))))
    meson, ninja = (shutil.which(tool) for tool in ("meson", "ninja"))
    if meson is None or ninja is None:
        raise ValueError("FreeBSD reference builds require Meson and Ninja")
    tools = ("--meson", meson, "--ninja", ninja, "--jobs", jobs)
    deps, result, source = (directory / name for name in ("dependencies", "result", "source"))
    subprocess.run([sys.executable, "-B", REFERENCE / "bootstrap_dependencies.py",
                    "--output", deps, *tools], env=env, check=True)
    subprocess.run([sys.executable, "-B", REFERENCE / "checkout.py", "--submodules", source], check=True)
    subprocess.run([sys.executable, "-B", REFERENCE / "build_reference.py",
                    "--source", source, *options, "--build-type", "release", "--output", result,
                    "--prefix", directory / "prefix", "--deps-prefix", deps / "prefix", *tools],
                   env=env, check=True)
    return result / "build-result.json"


def retain_reference(directory, output, *, include_logs):
    for name in ("dependencies", "result"):
        source, retained = directory / name, output / "reference" / name
        retained.mkdir(parents=True, exist_ok=True)
        for path in source.glob("*-result.json"):
            shutil.copy(path, retained)
        for path in source.glob("*.log"):
            if include_logs or (name == "result" and path.name == "compiler-version.log"):
                shutil.copy(path, retained)
    meson_log = directory / "result/build/meson-logs/meson-log.txt"
    if include_logs and meson_log.is_file():
        shutil.copy(meson_log, output / "reference/result")


def run_guest(args, plan):
    args.jobs = os.environ.get("CARGO_BUILD_JOBS", "1")
    args.job = plan.job()
    args.hyperfine = args.valgrind = None
    with TemporaryDirectory(prefix="gnunet-reference.") as scratch:
        directory = Path(scratch)
        reference_ready = False
        try:
            args.reference = build_reference(directory, plan.reference_options, args.jobs)
            reference_ready = True
            timer_ready = True
            if "hyperfine" in plan.tools:
                prefix = directory / "hyperfine"
                timer = subprocess.run(["sh", CI / "install-hyperfine.sh", prefix], check=False)
                timer_ready = timer.returncode == 0
                if timer_ready:
                    args.hyperfine = prefix / "bin/hyperfine"
            return run_and_summarize(args) and timer_ready
        finally:
            retain_reference(directory, args.output, include_logs=not reference_ready)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=WORKLOADS)
    parser.add_argument("suite")
    parser.add_argument("--output", type=Path, default=Path("target/ci/performance"))
    args = parser.parse_args()
    plan = next((plan for plan in portable_suites(args.workload) if plan.suite == args.suite), None)
    if plan is None:
        parser.error(f"{args.workload} does not select the FreeBSD {args.suite} suite")
    try:
        return int(not run_guest(args, plan))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
