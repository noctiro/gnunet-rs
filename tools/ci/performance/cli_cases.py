"""Build each selected command once and run its verified performance cases."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys


COMPARE = Path(__file__).resolve().parents[2] / "performance" / "compare"


@dataclass(frozen=True)
class Case:
    report: str
    flags: tuple[str, ...]


@dataclass(frozen=True)
class Workload:
    name: str
    runner: str
    cases: tuple[Case, ...]

    @property
    def reference_option(self):
        return f"--with-{self.name}"


WORKLOADS = (
    Workload("base32", "base32_cli.py", tuple(
        Case(f"base32-{mode}-{size}", ("--mode", mode, "--bytes", str(size)))
        for size in (64, (1 << 20) + 1) for mode in ("encode", "decode")
    )),
    Workload("ecc", "ecc_cli.py", tuple(
        Case(f"ecc-{count}", ("--keys", str(count))) for count in (1, 1024)
    )),
)
CLI_WORKLOADS = tuple(workload.name for workload in WORKLOADS)


def workloads(selection):
    return tuple(workload for workload in WORKLOADS if selection in ("all", workload.name))


def compare(args):
    def invoke(script, *options):
        command = [sys.executable, "-B", COMPARE / script, *options]
        print("Running:", *command, flush=True)
        return subprocess.run(command, check=False).returncode == 0

    passed = True
    for workload in workloads(args.workload):
        receipt = args.output / "build" / f"{workload.name}.json"
        if not invoke("build_actor.py", "--app", f"gnunet-{workload.name}", "--output", receipt):
            passed = False
            continue
        for case in workload.cases:
            passed &= invoke(workload.runner, "--reference", args.reference, "--rust-tool-build", receipt,
                             "--hyperfine", args.hyperfine, "--output", args.output / case.report, *case.flags)
    return int(not passed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload", choices=("all", *CLI_WORKLOADS), default="all")
    parser.add_argument("--reference-options", action="store_true", help="print the required C build switches")
    for name in ("reference", "output", "hyperfine"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args(argv)
    if args.reference_options:
        print(*(workload.reference_option for workload in workloads(args.workload)))
        return 0
    if None in (args.reference, args.output, args.hyperfine):
        parser.error("specify --reference, --output and --hyperfine")
    return compare(args)


if __name__ == "__main__":
    raise SystemExit(main())
