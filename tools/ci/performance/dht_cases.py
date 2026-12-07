"""Run DHT cases with common release actors and separate private networks."""

import argparse
from dataclasses import dataclass
from pathlib import Path

from commands import COMPARE, build_c_driver, run

DHT_WORKLOADS = ("dht-cache", "dht-put-get")


@dataclass(frozen=True)
class Case:
    suite: str
    workload: str
    cache: str

    @property
    def report(self):
        return f"{self.suite}-{self.cache}"


def cases(workload):
    return tuple(case for case in (
        *(Case("dht-cache", "get", cache) for cache in ("heap", "memory", "temporary")),
        Case("dht-put-get", "put-get", "heap"),
    ) if workload in ("all", case.suite))


def compare(args):
    with build_c_driver("dht_cache_traffic", args.reference, args.output / "build/dht-cache-traffic",
                        network="dht") as driver:
        if driver is None:
            return 1
        passed = True
        for case in cases(args.workload):
            passed &= run(COMPARE / "dht_cache.py", "--reference", args.reference, "--c-driver-build", driver,
                          "--rust-service-build", args.rust_service_build, "--rust-pils-build", args.rust_pils_build,
                          "--workload", case.workload, "--cache", case.cache, "--output", args.output / case.report,
                          network="dht")
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload", required=True, choices=("all", *DHT_WORKLOADS))
    for name in ("reference", "rust-service-build", "rust-pils-build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    return compare(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
