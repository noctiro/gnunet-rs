#!/usr/bin/env python3
"""Compare the installed FS publish helpers on the same warm directory tree."""
import argparse
import os
from pathlib import Path
import platform
from struct import Struct
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from cli import commands, measure
from daemon_compare.fs_scan_contract import COUNTED, DIRECTORY, FILE, FINISHED, HEADER, HELPER, METADATA
from daemon_compare.processes import Harness, private_environment
import dhat
from execution import recording
from reporting import command_work_comparison, order, paired


PROFILE = "fs_scan_benchmark"
MAX_FILES = 4096
FILES_PER_DIRECTORY = 32
EMPTY_METADATA = Struct("!III").pack(2, 0, 0)


def make_tree(root, files):
    """Keep the number of children per directory and the total file count bounded."""
    if type(files) is not int or not 1 <= files <= MAX_FILES:
        raise ValueError(f"files must be between 1 and {MAX_FILES}")
    root.mkdir()
    directories, paths = {os.fsencode(root)}, set()
    for index in range(files):
        directory = root / f"dir-{index // FILES_PER_DIRECTORY:03d}"
        if index % FILES_PER_DIRECTORY == 0:
            directory.mkdir()
            directories.add(os.fsencode(directory))
        path = directory / f"file-{index:04d}.txt"
        path.write_bytes(b"GNUnet scan fixture\n")
        paths.add(os.fsencode(path))
    return directories, paths


def verify_tree(stream, root, directories, files):
    """Validate the complete scan in either directory iteration order."""
    missing_directories, missing_files, missing_metadata = set(directories), set(files), set(files)
    parents = []
    counted = False
    # Each directory emits enter/leave, each file progress/metadata, followed
    # by two empty markers. A broken actor cannot make validation read more.
    for _ in range(2 * (len(directories) + len(files)) + 2):
        header = stream.read(HEADER.size)
        if len(header) != HEADER.size:
            break
        size, kind = HEADER.unpack(header)
        if size < HEADER.size:
            raise ValueError("FS scanner emitted an invalid frame size")
        body = stream.read(size - HEADER.size)
        if len(body) != size - HEADER.size:
            raise ValueError("FS scanner emitted a truncated frame")
        path, separator, metadata = body.partition(b"\0")
        if not counted:
            if kind == DIRECTORY and separator and not metadata:
                if path == b".." and parents:
                    parents.pop()
                    continue
                in_parent = os.path.dirname(path) == parents[-1] if parents else path == root
                if path in missing_directories and in_parent:
                    missing_directories.remove(path)
                    parents.append(path)
                    continue
            if (kind == FILE and separator and not metadata and parents
                    and path in missing_files and os.path.dirname(path) == parents[-1]):
                missing_files.remove(path)
                continue
            if kind == COUNTED and not body and not (missing_directories or missing_files or parents):
                counted = True
                continue
        else:
            if kind == METADATA and separator and metadata in (b"", EMPTY_METADATA) and path in missing_metadata:
                missing_metadata.remove(path)
                continue
            if kind == FINISHED and not body and not missing_metadata and not stream.read(1):
                return True
        raise ValueError("FS scanner emitted an unexpected progress, metadata or terminal frame")
    raise ValueError("FS scanner did not finish the expected directory tree")


def compare(trials, files):
    return command_work_comparison(trials, files, "files_per_second")


def run(args):
    output = args.output.absolute()
    report_name = "fs-scan" if args.hyperfine is not None else "fs-allocations"
    report = {"schema": 2, "profile": f"{report_name} ({args.files:,} files)", "platform": platform.platform(),
              "logical_cpus": os.cpu_count(), "settings": {"files": args.files, "timeout": args.timeout},
              "trials": []}
    with recording(output, report) as bind:
        tools = {name: path.resolve(strict=True) for name, path in
                 (("hyperfine", args.hyperfine), ("valgrind", args.valgrind)) if path is not None}
        actors = bind(args.reference, PROFILE,
                      targets={"rust_helper": ("bin", HELPER, f"apps/{HELPER}/Cargo.toml")},
                      receipts={"rust_helper": args.rust_helper_build}, extra=tools)
        with tempfile.TemporaryDirectory(prefix="gn-scan-") as scratch:
            runtime = Path(scratch)
            root = runtime / "scan"
            directories, files = make_tree(root, args.files)
            tree_path = os.fsencode(root)
            report["fixture"] = {"files": len(files), "directories": len(directories), "metadata": "disabled"}

            def verify(path):
                with path.open("rb") as stream:
                    return verify_tree(stream, tree_path, directories, files)

            with Harness(output, private_environment(runtime, empty_path=True), report=report) as harness:
                programs = {side: actors.programs[f"{side}_helper"] for side in ("c", "rust")}
                arguments = [str(root), "-"]
                if args.hyperfine is not None:
                    report["settings"].update(trials=args.trials, runs=args.runs, warmup=args.warmup)
                    for trial in range(args.trials):
                        pairs = commands(programs, arguments, actors.reference.environment, order(trial))
                        report["trials"].append(measure(harness, actors.programs["hyperfine"], pairs, verify,
                                                        output=output / f"trial-{trial}-hyperfine.json",
                                                        runs=args.runs, warmup=args.warmup, timeout=args.timeout))
                if args.valgrind is not None:
                    report["dhat"] = dhat.measure(harness, actors.programs["valgrind"], programs, arguments,
                                                  actors.reference.environment, verify, cwd=runtime,
                                                  timeout=args.timeout)
        comparison = compare(report["trials"], args.files) if args.hyperfine is not None else {}
        if args.valgrind is not None:
            results = report["dhat"]["results"]
            comparison["allocations"] = {
                metric: paired([results["c"][metric]], [results["rust"][metric]]) for metric in dhat.METRICS.values()
            }
        report["comparison"] = comparison
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="official C build-result.json")
    parser.add_argument("--rust-helper-build", type=Path, required=True, help="Rust FS helper build_actor.py receipt")
    parser.add_argument("--hyperfine", type=Path, help="Hyperfine executable for timed trials")
    parser.add_argument("--valgrind", type=Path, help="Valgrind executable for one DHAT pair (Linux)")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--files", type=int, default=2048)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=90, help="seconds per trial or profiled run")
    args = parser.parse_args(argv)
    if args.hyperfine is None and args.valgrind is None:
        parser.error("select --hyperfine, --valgrind, or both")
    if args.valgrind is not None and sys.platform != "linux":
        parser.error("--valgrind requires Linux")
    for name, minimum, maximum in (("files", 1, MAX_FILES), ("trials", 1, 12), ("runs", 2, 200),
                                    ("warmup", 0, 30), ("timeout", 1, 300)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name} must be between {minimum} and {maximum}")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
