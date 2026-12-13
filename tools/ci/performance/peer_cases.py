"""Run the selected verified CORE workloads inside separate private networks."""

import argparse
from dataclasses import dataclass, replace
from pathlib import Path
import sys

from commands import COMPARE, build_c_driver, run

from peer_contract import DEFAULT_TRIALS, DEFAULT_WARMUP, ExpectedPeer, Mode, batch_size

TRANSPORTS = ("tcp", "udp")
PEER_WORKLOADS = (
    *(f"{transport}-{mode}" for mode in ("peers", "paced", "mixed") for transport in TRANSPORTS),
    "peer-allocations",
)


@dataclass(frozen=True)
class Case:
    name: str
    payload_bytes: int
    window: int
    operations: int
    mode: Mode = Mode.PAIRED
    offer_rate: int | None = None
    warmup: int = DEFAULT_WARMUP

    def report(self, transport):
        return f"peer-{transport}-{self.name}"

    def parameters(self, transport):
        timeout = 300 if self.mode is Mode.HEAP or (transport == "udp" and self.offer_rate is None) else 150
        trials = {Mode.HEAP: 2, Mode.MIXED: 2, Mode.UNCORKED: 1}.get(self.mode, DEFAULT_TRIALS)
        settings = {"transport": transport, "family": "both", "trials": trials, "payload_bytes": self.payload_bytes,
                    "window": self.window, "operations": self.operations, "warmup": self.warmup, "timeout": timeout}
        if self.offer_rate is not None:
            settings.update(offer_rate=self.offer_rate, ack_deadline_ms=25, drain_timeout_ms=10000)
        return settings

    @property
    def cork(self):
        return "bounded" if self.window > 1 and self.mode is not Mode.UNCORKED else "off"

    def expectation(self, transport):
        settings = self.parameters(transport)
        settings["core_batch"] = batch_size(transport, self.window, self.payload_bytes, self.cork)
        return ExpectedPeer(self.mode, settings)

    def options(self, transport):
        parameters = (arg for key, value in self.parameters(transport).items()
                      for arg in ("--" + key.replace("_", "-"), str(value)))
        extra = {Mode.MIXED: ("--pairing", "mixed"), Mode.UNCORKED: ("--check-rust-uncorked",)}
        return (*parameters, "--cork", self.cork, *extra.get(self.mode, ()))


LATENCY = Case("latency", 64, 1, 2_000)
THROUGHPUT = {"tcp": Case("throughput", 8192, 16, 12_000), "udp": Case("throughput", 512, 8, 6_000)}
UNCORKED = {transport: replace(case, name="rust-uncorked", mode=Mode.UNCORKED) for transport, case in THROUGHPUT.items()}
# Hold the payload, outstanding work and offer window constant across rates and transports.
PACED_SECONDS = 8
PACED = tuple(Case(f"paced-{rate}", 512, 16, PACED_SECONDS * rate, offer_rate=rate)
              for rate in (500, 2_000, 8_000))
MIXED = Case("mixed", 512, 8, 6_000, Mode.MIXED)


def cases(workload, transport):
    throughput = THROUGHPUT[transport]
    groups = []
    if workload in ("all", f"{transport}-peers"):
        groups.extend((LATENCY, throughput, UNCORKED[transport]))
    if workload in ("all", f"{transport}-paced"):
        groups.extend(PACED)
    if workload in ("all", f"{transport}-mixed"):
        groups.append(MIXED)
    if workload in ("all", "peer-allocations"):
        groups.append(replace(throughput, name="allocations", operations=512, mode=Mode.HEAP, warmup=64))
    return tuple(groups)


def selected_cases(workload):
    return tuple((transport, case) for transport in TRANSPORTS for case in cases(workload, transport))


def compare(args):
    selected = selected_cases(args.workload)
    if not selected:
        raise ValueError(f"no peer cases for {args.workload}")
    runnable = []
    for transport, case in selected:
        if case.mode is Mode.HEAP and args.valgrind is None:
            print(f"{case.report(transport)} requires Valgrind", file=sys.stderr)
        else:
            runnable.append((transport, case))
    if not runnable:
        return 1

    # A combined peer reference links the same CORE driver for TCP and UDP.
    first_transport = runnable[0][0]
    with build_c_driver("core_traffic", args.reference, args.output / "build/core-traffic",
                        "--transport", first_transport, network=f"peer_{first_transport}") as driver:
        if driver is None:
            return 1
        passed = len(runnable) == len(selected)
        for transport, case in runnable:
            options = case.options(transport) + (("--valgrind", args.valgrind) if case.mode is Mode.HEAP else ())
            passed &= run(COMPARE / "peer.py", "--reference", args.reference, "--c-driver-build", driver,
                          "--rust-node-build", args.rust_node_build,
                          "--rust-hello-build", args.rust_hello_build, "--output", args.output / case.report(transport),
                          *options, network=f"peer_{transport}")
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload", required=True, choices=("all", *PEER_WORKLOADS))
    for name in ("reference", "rust-node-build", "rust-hello-build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--valgrind", type=Path)
    return compare(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
