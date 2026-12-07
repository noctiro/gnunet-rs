"""Build and compare the same local IPC actors on each benchmark runner."""
import argparse
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
import sys

from commands import COMPARE, build_c_driver, run


@dataclass(frozen=True)
class Client:
    app: str
    binary: str
    features: tuple[str, ...] = ()


@dataclass(frozen=True)
class NativeCase:
    workload: str
    report: str | None = None
    options: tuple[str, ...] = ()
    client: Client | None = None

    @property
    def name(self):
        return self.report if self.report is not None else self.workload


@dataclass(frozen=True)
class Profile:
    name: str
    sqlite: bool = False
    heap: bool = False
    native_cases: tuple[NativeCase, ...] = ()
    c_driver: str | None = None

    def cases(self):
        return self.native_cases or (NativeCase(self.name),)


PROFILES = (
    Profile("statistics", heap=True, native_cases=(
        NativeCase("statistics", client=Client("gnunet-cli", "gnunet-statistics", ("statistics",))),
        NativeCase("statistics-watch"),
        NativeCase("statistics-churn"),
    )),
    Profile("pils", native_cases=(NativeCase("pils", client=Client("gnunet-pils", "gnunet-pils")),)),
    Profile("core", native_cases=(
        NativeCase("core-local", "core-local-small", ("--payload-bytes", "32")),
        NativeCase("core-local", "core-local-large", ("--payload-bytes", "32768")),
    )),
    Profile("cadet", native_cases=(
        NativeCase("cadet-local", "cadet-local-small", ("--payload-bytes", "32")),
        NativeCase("cadet-local", "cadet-local-large", ("--payload-bytes", "32768")),
    )),
    Profile("datastore", sqlite=True, heap=True, native_cases=(
        NativeCase("datastore", options=("--payload-bytes", "1024")),
        NativeCase("datastore", "datastore-large", ("--payload-bytes", "32768")),
        NativeCase("datastore", "datastore-reopen", ("--payload-bytes", "8192", "--retained-records", "1024")),
    )),
    Profile("peerstore"),
    Profile("namecache", sqlite=True, native_cases=(NativeCase("namecache"), NativeCase("namecache-cycle")),
            c_driver="namecache_client"),
    Profile("namestore", sqlite=True),
    Profile("identity"),
)
NATIVE_REPORTS = tuple(case.name for profile in PROFILES for case in profile.cases())
HEAP_REPORTS = tuple(f"{profile.name}-allocations" for profile in PROFILES if profile.heap)
NAT = Profile("nat", native_cases=(NativeCase("nat-ipv4"), NativeCase("nat-ipv6")))
NAT_REPORTS = tuple(case.name for case in NAT.cases())
NAT_REFERENCE_OPTIONS = ("--with-nat",)
# NAMESTORE's reference scope also builds IDENTITY; STATISTICS is always built.
REFERENCE_OPTIONS = ("--with-pils", "--with-core", "--with-cadet", "--with-datastore", "--with-peerstore",
                     "--with-namecache", "--with-namestore")


def compare(args):
    output = args.output
    build_dir = output / "build"
    passed = not args.require_cli or args.hyperfine is not None
    if not passed:
        print("Hyperfine is unavailable; running IPC measurements without the required CLI comparisons",
              file=sys.stderr)

    def invoke(script, *argv):
        nonlocal passed
        success = run(COMPARE / script, *argv)
        passed &= success
        return success

    selected = [(profile, args.native) for profile in PROFILES]
    if args.nat:
        selected.append((NAT, True))
    for profile, native in selected:
        instrument = args.valgrind is not None and profile.heap
        if not (native or instrument):
            continue
        receipt = build_dir / f"{profile.name}.json"
        features = ["--no-default-features", "--features", "sqlite"] if profile.sqlite else []
        if not invoke("build_actor.py", "--app", f"gnunet-service-{profile.name}", "--output", receipt, *features):
            continue
        common = ["--reference", args.reference, "--rust-service-build", receipt]
        driver_build = (build_c_driver(profile.c_driver, args.reference, build_dir / f"{profile.name}-driver")
                        if profile.c_driver is not None else nullcontext())
        with driver_build as driver:
            if profile.c_driver is not None:
                if driver is None:
                    passed = False
                    continue
                common.extend(("--c-driver-build", driver))
            if native:
                for case in profile.cases():
                    options = ["--timeout", "90", "--operations", "2000"]
                    if (client := case.client) is not None and args.hyperfine is not None:
                        client_receipt = build_dir / f"{case.name}-cli.json"
                        features = ["--no-default-features", "--features", ",".join(client.features)] if client.features else []
                        if invoke("build_actor.py", "--app", client.app, "--bin", client.binary, "--output", client_receipt,
                                  *features):
                            options.extend(("--hyperfine", args.hyperfine, "--rust-client-build", client_receipt))
                    invoke("run.py", *common, "--profile", case.workload, *options, *case.options,
                           "--output", output / case.name)
            if instrument:
                invoke("run.py", *common, "--profile", profile.name,
                       "--valgrind", args.valgrind, "--trials", "2", "--operations", "400",
                       "--warmup", "40", "--timeout", "90", "--output", output / f"{profile.name}-allocations")
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-options", action="store_true", help="print the official build switches")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--nat", action="store_true", help="compare both NAT registration address families")
    parser.add_argument("--hyperfine", type=Path)
    parser.add_argument("--require-cli", action="store_true",
                        help="fail if CLI comparisons cannot run, while retaining daemon measurements")
    parser.add_argument("--valgrind", type=Path)
    args = parser.parse_args()
    if args.reference_options:
        print(*(REFERENCE_OPTIONS + (NAT_REFERENCE_OPTIONS if args.nat else ())))
        return 0
    if args.reference is None or args.output is None:
        parser.error("specify --reference and --output")
    if not (args.native or args.nat or args.valgrind is not None):
        parser.error("select --native, --nat or --valgrind")
    if (args.hyperfine is not None or args.require_cli) and not args.native:
        parser.error("--hyperfine and --require-cli require --native")
    return compare(args)


if __name__ == "__main__":
    sys.exit(main())
