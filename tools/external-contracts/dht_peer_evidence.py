#!/usr/bin/env python3
"""Verify exact TEST blocks across original direct IPv4 DHT peer restarts."""

import argparse
from dataclasses import dataclass
from pathlib import Path

from dht_evidence import (
    BuildProjection, CHECKPOINTS, case_ref, daemon_record, log_ref, official_images, reference_build,
    reference_record, require_reference_origin, run_case, rust_build_inputs, stage_c_libraries, validate_build,
)
from dht_peer_result import MAX_COMMANDS, daemon_roles, require_dht_peer_result
from reference.daemon_compare.dht_contract import DHT_PEERS, CacheMode
from reference.daemon_compare.dht_observations import PEER_DIRECTIONS, PEER_PORTS
from reference.linux_image_mappings import snapshot_mappings
from retained_linux_images import RetainedLinuxImages
from statistics_watch_initial import Artifacts, bounded, decode, require, sha


CASE = "dht.direct-ipv4-peer-restart:case:1"
PROFILE = "dht-private-linux-ipv4-peer"
ADAPTER = "dht-ipv4-peer-linux"


@dataclass(frozen=True)
class PeerSlot:
    direction: str

    def __post_init__(self):
        require(self.direction in PEER_DIRECTIONS, "wrong DHT peer review direction")

    @property
    def identity(self):
        return {"requirement": CASE, "profile": PROFILE, "adapter": ADAPTER, "direction": self.direction}

    @property
    def record_prefix(self):
        return ADAPTER

    @classmethod
    def from_receipt(cls, receipt):
        slot = cls(receipt["direction"])
        require(all(receipt[key] == value for key, value in slot.identity.items()), "wrong DHT peer review slot")
        return slot


def run_records(report, _slot):
    row = run_case(report, DHT_PEERS)
    require(row["nodes"].keys() == PEER_PORTS.keys(), "wrong original DHT peer topology")
    for node in row["nodes"].values():
        checks, commands = node["checks"], node["commands"]
        require(node["cleanup_errors"] == [] and 0 < len(commands) <= MAX_COMMANDS
                and all(check["passed"] is True for check in checks)
                and {"configuration-unchanged", "owned-runtime-removed"} <= {check["name"] for check in checks},
                "unclean original DHT peer runtime")
    return row


def node_records(report, side, node):
    case = f"{DHT_PEERS}/{side}"
    yield case_ref(case, node["configuration"])
    roles = daemon_roles(side)
    for index, command in enumerate(node["commands"], 1):
        for channel in ("stdout", "stderr"):
            yield log_ref(case, command, index, channel)
        if command["name"] in roles:
            actor = report["participants"][roles[command["name"]]]
            for phase in CHECKPOINTS:
                for _, ref in snapshot_mappings(command[phase], actor):
                    yield ref


def retained_records(artifacts, report, row, _slot):
    records = {}

    def add(ref):
        value = artifacts.run_ref(ref)
        require(records.setdefault(value["path"], value["sha256"]) == value["sha256"],
                "conflicting original DHT peer artifacts")

    add(reference_record(report))
    for ref in report["rust_build"].values():
        add(ref)
    for side, node in row["nodes"].items():
        for ref in node_records(report, side, node):
            add(ref)
    return records


def runtime_processes(artifacts, report, row, staged):
    directory = artifacts.root / artifacts.run
    require_dht_peer_result(directory / DHT_PEERS, row, report, RetainedLinuxImages(directory))
    processes, official = [], {}
    for side in PEER_PORTS:
        node = row["nodes"][side]
        case = f"{DHT_PEERS}/{side}"
        roles = daemon_roles(side)
        artifacts.observed(case_ref(case, node["configuration"]))
        checks = {}
        for check in node["checks"]:
            checks.setdefault(check["name"], []).append(check.get("observation"))
        for index, command in enumerate(node["commands"], 1):
            for channel in ("stdout", "stderr"):
                artifacts.observed(log_ref(case, command, index, channel))
            name = command["name"]
            if name not in roles:
                continue
            role = f"{side}-{name}"
            actor = roles[name]
            require(checks.get(f"{name}-graceful-exit") == [{"actual": 0, "expected": 0}]
                    and all(checks.get(f"{name}-{event}") == [None]
                            for event in ("stopped-on-request", "socket-removed")),
                    "original DHT peer did not retire cleanly: " + role)
            processes.append(daemon_record(artifacts, command, report["participants"][actor], role))
            official.update(official_images(command["ready_images"], staged, actor, CacheMode.HEAP))
    return processes, list(official.values())


def project(artifacts, receipt, report, reference, rust, slot):
    row = run_records(report, slot)
    refs, originals, generated, version = reference_build(artifacts, receipt, report, reference)
    refs.extend(rust_build_inputs(artifacts, receipt, report, reference, rust))
    processes, libraries = runtime_processes(artifacts, report, row, stage_c_libraries(reference))
    refs.extend(libraries)
    binaries = [*report["participants"].values(), *originals.values()]
    return BuildProjection(tuple(refs), tuple(binaries), rust["compiler"], rust["actors"]["rust_service"]["argv"],
                           rust["host"], generated, version, processes)


def verify(root, receipt):
    slot = PeerSlot.from_receipt(receipt)
    require_reference_origin(receipt)
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original DHT peer comparison")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, slot)
    require(artifacts.by_path == retained_records(artifacts, report, row, slot), "wrong frozen DHT peer artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    expected = project(artifacts, receipt, report, reference, rust, slot)
    require(receipt["processes"] == expected.processes, "DHT peer receipt differs from the original lifecycle")
    validate_build(artifacts, receipt, expected, PROFILE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    raw = bounded(args.receipt)
    verify(args.evidence_root, decode(raw))
    print(f'{{"receipt_sha256": "{sha(raw)}", "semantic_verdict": "pass"}}')


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"DHT peer evidence rejected: {error}")
