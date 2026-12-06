#!/usr/bin/env python3
"""Run local Python tool controls; no external C checkout or services required."""
import argparse
import importlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

RUNNER = Path(__file__).resolve()
ROOT = RUNNER.parent.parent
ROOTS = (".github", "tools", "apps", "adapters", "crates", "platform", "tests")
EXCLUDED = {"target", ".git", "__pycache__"}
SELF_TESTS = (
    "tools/api_inventory/check.py",
    "tools/interop/run_reference.py",
    "tools/reference/hello_owner.py",
)
# These checks are standalone programs rather than unittest modules.
SCRIPT_SUITES = {
    "crates/gnunet-idna/tools/guard_tests.py",
    "tools/reference/statistics-clock/selftest.py",
}
DESKTOP_TOOLS = ("tools/ci/desktop/", "tools/rust_build/")


def scripts(root):
    """Find maintained Python sources without traversing build output or links."""
    def fail(error):
        raise error

    for directory in ROOTS:
        start = root / directory
        if start.is_symlink():
            raise ValueError(f"Python source directory must not be a symlink: {start}")
        if not start.exists():
            continue
        for base, directories, files in os.walk(start, followlinks=False, onerror=fail):
            directories[:] = sorted(
                name for name in directories
                if name not in EXCLUDED and not (Path(base) / name).is_symlink()
            )
            for name in sorted(files):
                if name.endswith(".py"):
                    path = Path(base) / name
                    mode = path.lstat().st_mode
                    if stat.S_ISLNK(mode):
                        raise ValueError(f"Python source must not be a symlink: {path}")
                    if not stat.S_ISREG(mode):
                        raise ValueError(f"expected a regular Python source: {path}")
                    yield path


def discover(root, group="all"):
    """Use the same source inventory for syntax checks and suite selection."""
    sources = sorted(path.relative_to(root).as_posix() for path in scripts(root))
    suites = []
    for path in sources:
        name = Path(path).name
        if name.startswith("test_") or name.endswith("_tests.py") or name in {"tests.py", "selftest.py"}:
            suites.append((path,))
    for path in SELF_TESTS:
        if path not in sources:
            raise ValueError(f"required self-test entry point missing: {path}")
        suites.append((path, "--self-test"))
    if group == "desktop":
        for prefix in DESKTOP_TOOLS:
            if not any(suite[0].startswith(prefix) for suite in suites):
                raise ValueError(f"no desktop tool tests discovered under {prefix}")
        suites = [suite for suite in suites if suite[0].startswith(DESKTOP_TOOLS)]
    return sources, sorted(suites)


def check_syntax(root, sources):
    """Compile without importing tools, starting services or creating bytecode."""
    failures = []
    for path in sources:
        try:
            compile((root / path).read_bytes(), path, "exec", dont_inherit=True)
        except SyntaxError as error:
            failures.append(f"{path}:{error.lineno}: {error.msg}")
        except OSError as error:
            failures.append(f"{path}: {error.strerror}")
    for diagnostic in failures:
        print(diagnostic, file=sys.stderr)
    count = len(sources)
    print(f"Python syntax: {count - len(failures)}/{count} passed", flush=True)
    return {"checked": count, "failures": failures}


def stop(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    process.wait()


def run_unittest_file(path):
    """Run one module with sibling helpers and the runner's shared tool imports."""
    import unittest

    sys.path[:0] = [str(path.resolve().parent), str(RUNNER.parent)]
    module = importlib.import_module(path.stem)
    tests = unittest.defaultTestLoader.loadTestsFromModule(module)
    if not tests.countTestCases():
        print(f"No unittest cases discovered in {path}", file=sys.stderr)
        return 1
    return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1


def run(root, sources, suites, timeout, output, group):
    output.mkdir(parents=True, exist_ok=False)
    syntax = check_syntax(root, sources)
    results = []
    for index, suite in enumerate(suites):
        started = time.monotonic()
        reason = None
        log_path = output / f"{index:02d}-{Path(suite[0]).stem}.log"
        argv = [sys.executable, "-B"]
        if len(suite) == 1 and suite[0] not in SCRIPT_SUITES:
            argv.extend((str(RUNNER), "--unittest-file"))
        argv.extend(suite)
        # Separate interpreters keep packages' identically named helper modules
        # isolated. Logs use files so verbose suites cannot fill the runner's RAM.
        with log_path.open("w+b") as log, subprocess.Popen(
            argv, cwd=root,
            start_new_session=os.name == "posix",
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONOPTIMIZE": ""},
            stdout=log, stderr=subprocess.STDOUT,
        ) as process:
            try:
                status = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                stop(process)
                status = process.returncode
                reason = f"timeout after {timeout:g}s"
            except BaseException:
                stop(process)
                raise
            if status and reason is None:
                reason = f"exit {status}"
            if reason:
                log.seek(0, os.SEEK_END)
                log.seek(max(0, log.tell() - 8192))
                print(log.read().decode("utf-8", errors="replace"), file=sys.stderr)
        result = {
            "suite": suite[0], "argv": argv, "exit_code": status, "failure": reason,
            "seconds": round(time.monotonic() - started, 3),
            "log": log_path.name,
        }
        results.append(result)
        print(f"{'FAIL' if reason else 'PASS'} {' '.join(suite)} ({result['seconds']:.2f}s)", flush=True)
    failed = [row for row in results if row["failure"] is not None]
    print(f"\nTool suites: {len(results) - len(failed)}/{len(results)} passed", flush=True)
    for row in failed:
        print(f"FAILED {row['suite']}: {row['failure']}", file=sys.stderr)
    passed = not (syntax["failures"] or failed)
    report = {"status": "passed" if passed else "failed", "group": group, "syntax": syntax, "suites": results}
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Tool logs: {output}", flush=True)
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unittest-file", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--list", action="store_true", help="list suites without running them")
    parser.add_argument("--group", choices=("all", "desktop"), default="desktop" if os.name == "nt" else "all",
                        help="suite scope; desktop checks packaging and Cargo helpers (default on Windows)")
    parser.add_argument("--timeout", type=float, default=120, help="seconds per suite (default: 120)")
    args = parser.parse_args()
    if args.unittest_file is not None:
        return run_unittest_file(args.unittest_file)
    if not 0 < args.timeout < float("inf"):
        parser.error("timeout must be finite and positive")
    sources, suites = discover(ROOT, args.group)
    if args.list:
        for suite in suites:
            print(" ".join(suite))
        return 0
    output = ROOT / "target/tool-controls" / f"{time.time_ns()}-{os.getpid()}"
    return run(ROOT, sources, suites, args.timeout, output, args.group)


if __name__ == "__main__":
    raise SystemExit(main())
