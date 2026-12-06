"""Build the selected FS actors and run the same cases on each CI host."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys


COMPARE = Path(__file__).resolve().parents[2] / "performance" / "compare"
CONTENT_BYTES = (1024, 4 * 1024 * 1024 + 1)
SCAN_FILES = (1, 2048)
SCAN_REFERENCE = ("--with-fs-scan-benchmark",)
PUBLISH_REFERENCE = (*SCAN_REFERENCE, "--with-datastore")
DOWNLOAD_REFERENCE = ("--with-fs-download-benchmark", "--with-datastore")


@dataclass(frozen=True)
class Case:
    mode: str
    extent: int
    script: str
    size_option: str
    actors: tuple[str, ...]
    reference_options: tuple[str, ...]
    tool: str | None = None

    @property
    def report(self):
        if self.mode == "allocations":
            return "fs-allocations"
        return f"fs-{self.mode}-{self.extent}"


CASES = (
    *(Case("scan", count, "fs_scan.py", "--files", ("helper",), SCAN_REFERENCE, "hyperfine") for count in SCAN_FILES),
    *(Case("content", size, "fs_content.py", "--bytes", ("publish",), SCAN_REFERENCE, "hyperfine") for size in CONTENT_BYTES),
    *(Case("publish", size, "fs_publish.py", "--bytes", ("publish", "datastore"), PUBLISH_REFERENCE)
      for size in CONTENT_BYTES),
    *(Case("download", size, "fs_download.py", "--bytes", ("download", "datastore", "pils", "fs"), DOWNLOAD_REFERENCE)
      for size in CONTENT_BYTES),
    Case("allocations", SCAN_FILES[-1], "fs_scan.py", "--files", ("helper",), SCAN_REFERENCE, "valgrind"),
)
FS_WORKLOADS = tuple(dict.fromkeys(f"fs-{case.mode}" for case in CASES))
ACTORS = {
    "helper": ("fs-scan.json", ("--app", "gnunet-helper-fs-publish")),
    "publish": ("fs-publish.json", ("--app", "gnunet-cli", "--bin", "gnunet-publish",
                                    "--no-default-features", "--features", "fs")),
    "datastore": ("fs-datastore.json", ("--app", "gnunet-service-datastore",
                                        "--no-default-features", "--features", "sqlite")),
    "download": ("fs-download.json", ("--app", "gnunet-cli", "--bin", "gnunet-download",
                                      "--no-default-features", "--features", "fs")),
    "pils": ("fs-pils.json", ("--app", "gnunet-service-pils")),
    "fs": ("fs-service.json", ("--app", "gnunet-service-fs")),
}


def cases(workload, *, heap=False):
    return tuple(case for case in CASES if workload == f"fs-{case.mode}"
                 or (workload == "all" and (heap or case.tool != "valgrind")))


def reference_options(selected):
    return tuple(dict.fromkeys(option for case in selected for option in case.reference_options))


def compare(args):
    selected = cases(args.workload, heap=args.heap)
    if not selected:
        raise ValueError(f"no FS cases selected for {args.workload}")
    passed = True

    def invoke(script, *options):
        nonlocal passed
        command = [sys.executable, "-B", COMPARE / script, *options]
        print("Running:", *command, flush=True)
        success = subprocess.run(command, check=False).returncode == 0
        passed &= success
        return success

    receipts = {}
    for case in selected:
        options = []
        if case.tool is not None:
            tool_path = getattr(args, case.tool)
            if tool_path is None:
                print(f"{case.report} requires --{case.tool}", file=sys.stderr)
                passed = False
                continue
            options += [f"--{case.tool}", tool_path]
        for actor in case.actors:
            if actor not in receipts:
                name, build_options = ACTORS[actor]
                receipt = args.output / "build" / name
                success = invoke("build_actor.py", *build_options, "--output", receipt)
                receipts[actor] = receipt if success else None
        if any(receipts[actor] is None for actor in case.actors):
            continue
        for actor in case.actors:
            options += [f"--rust-{actor}-build", receipts[actor]]
        invoke(case.script, "--reference", args.reference, case.size_option, str(case.extent),
               "--output", args.output / case.report, *options)
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload", required=True, choices=("all", *FS_WORKLOADS))
    parser.add_argument("--heap", action="store_true", help="include DHAT in the all workload")
    parser.add_argument("--reference-options", action="store_true", help="print official build switches")
    for name in ("reference", "output", "hyperfine", "valgrind"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.reference_options:
        print(" ".join(reference_options(cases(args.workload))))
        return 0
    if args.reference is None or args.output is None:
        parser.error("specify --reference and --output")
    return compare(args)


if __name__ == "__main__":
    raise SystemExit(main())
