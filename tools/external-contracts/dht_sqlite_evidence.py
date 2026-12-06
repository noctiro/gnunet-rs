#!/usr/bin/env python3
"""Verify an exact TEST block across a private DHT SQLite restart."""

import argparse
from dataclasses import dataclass
from pathlib import Path

from dht_sqlite_result import require_dht_sqlite_result
from dht_evidence import (
    BuildProjection, CHECKPOINTS, DIRECTIONS, UNCLEAN, case_ref, daemon_record, log_ref, official_images,
    reference_build, reference_record, require_reference_origin, run_case, rust_build_inputs, stage_c_libraries,
    validate_build,
)
from reference.daemon_compare.dht_contract import (
    C_IPV4_PORT, CacheMode, DHT_SQLITE_CHECKS, RUNTIME_PREFIX, configuration, dht_daemon_roles,
)
from resolver_forward_hosts import absolute, successful
from statistics_watch_initial import Artifacts, bounded, decode, require, sha


SQLITE_MODES = (CacheMode.TEMPORARY, CacheMode.MEMORY)


@dataclass(frozen=True)
class RestartSlot:
    cache: CacheMode
    direction: str

    def __post_init__(self):
        require(self.cache in SQLITE_MODES and self.direction in DIRECTIONS,
                "wrong DHT SQLite review slot")

    @property
    def case(self):
        return f"{self.direction}-sqlite-{self.cache.value}"

    @property
    def record_prefix(self):
        return f"dht-sqlite-{self.cache.value}"

    @property
    def identity(self):
        return {
            "requirement": f"dht.sqlite-{self.cache.value}-restart:case:1",
            "profile": f"dht-private-linux-sqlite-{self.cache.value}",
            "adapter": f"{self.record_prefix}-linux",
            "direction": self.direction,
        }

    @classmethod
    def from_receipt(cls, receipt):
        for cache in SQLITE_MODES:
            slot = cls(cache, receipt["direction"])
            if all(receipt[key] == value for key, value in slot.identity.items()):
                return slot
        raise ValueError("wrong DHT SQLite review slot")


def run_records(report, slot):
    row = run_case(report, slot.case)
    require(row["cleanup_errors"] == []
            and (row["direction"], row["cache"]) == (slot.direction, slot.cache.value)
            and row["owned_runtime_removed"] is True
            and row["linux_image_capture"] == {"status": "matched", "matched": dht_daemon_roles(slot.direction)},
            "missing DHT SQLite capture, retirement, or cleanup")
    return row


def retained_records(artifacts, report, row, slot):
    refs = [reference_record(report), case_ref(slot.case, row["configuration"]), *report["rust_build"].values()]
    roles = dht_daemon_roles(slot.direction)
    for index, command in enumerate(row["commands"], 1):
        refs.extend(log_ref(slot.case, command, index, stream) for stream in ("stdout", "stderr"))
        if command["name"] in roles:
            refs.extend(item["artifact"] for phase in CHECKPOINTS for item in command[phase]["mapped_files"])
    retained = {}
    for ref in refs:
        value = artifacts.run_ref(ref)
        require(retained.setdefault(value["path"], value["sha256"]) == value["sha256"],
                "conflicting DHT SQLite observations")
    return retained


def runtime_processes(artifacts, report, row, slot, staged):
    case, direction = slot.case, slot.direction
    checks = row["checks"]
    require(all(check["passed"] is True for check in checks)
            and DHT_SQLITE_CHECKS[case] | {"owned-runtime-removed"} <= {item["name"] for item in checks},
            "missing DHT SQLite restart checks")
    runtime = absolute(row["owned_runtime"])
    require(runtime.parent == Path("/tmp") and runtime.name.startswith(RUNTIME_PREFIX)
            and len(str(runtime / "dht.sock").encode()) < 108, "wrong DHT SQLite runtime location")
    config = row["configuration"]
    require(config["path"] == "dht.conf" and artifacts.observed(case_ref(slot.case, config)) == configuration(
        runtime, 0 if direction == "C-to-Rust" else C_IPV4_PORT, slot.cache).encode(),
        "DHT configuration does not match the original SQLite run")
    require_dht_sqlite_result(artifacts.root / artifacts.run / case, case, row, checks, report["participants"])

    roles = dht_daemon_roles(direction)
    client_impl = "c" if direction == "C-to-Rust" else "rust"
    client_roles = {"get": "client", "put": "put", "hello": "hello", "monitor": "monitor"}
    uid = row["owned_uid"]
    pids = [command["pid"] for command in row["commands"]]
    require(type(uid) is int and uid > 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(pids) == len(set(pids)), "invalid DHT SQLite process identities")
    config_path = absolute(row["commands"][0]["argv"][2])
    require(config_path.parts[-2:] == (case, config["path"]), "wrong DHT SQLite command configuration path")
    processes, official, seen = [], {}, []
    for index, command in enumerate(row["commands"], 1):
        name = command["name"]
        service = name in roles
        long_lived = service or name == "monitor"
        actor = roles[name] if service else f"{client_impl}_{client_roles[name]}"
        participant = report["participants"][actor]
        argv = command["argv"]
        require(argv[:5] == [participant["path"], "-c", str(config_path), "-L", "ERROR"]
                and (not service or len(argv) == 5) and command["configuration"] == config
                and command["one_shot"] is not long_lived and command["owned_process_group"] is True
                and command["diagnostic"] is False and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if long_lived else None)
                and command.get("timed_out") is (None if long_lived else False)
                and all(flag not in command for flag in UNCLEAN), "wrong or unclean DHT SQLite command: " + name)
        for stream in ("stdout", "stderr"):
            artifacts.observed(log_ref(slot.case, command, index, stream))
        if not service:
            require(all(phase not in command for phase in CHECKPOINTS), "unreviewed DHT CLI image capture")
            continue
        count = 2 if name == "dht-restarted" else 1
        observed = [item.get("observation") for item in checks if item["name"] == name + "-owns-listener"]
        require(observed == [{"pid": command["pid"], "uid": uid}] * count,
                "DHT SQLite listener belongs to a different process: " + name)
        exit_check = [item.get("observation") for item in checks if item["name"] == name + "-graceful-exit"]
        require(exit_check == [{"actual": 0, "expected": 0}], "DHT SQLite did not observe service exit: " + name)
        for suffix in ("stopped-on-request", "socket-removed"):
            require(sum(item["name"] == f"{name}-{suffix}" for item in checks) == 1,
                    "DHT SQLite did not retire service: " + name)
        processes.append(daemon_record(artifacts, command, participant, name))
        official.update(official_images(command["ready_images"], staged, actor, slot.cache))
        seen.append(name)
    require(seen == list(roles), "wrong DHT SQLite service lifecycle order")
    return processes, list(official.values())


def project(artifacts, receipt, report, reference, rust, slot):
    row = run_records(report, slot)
    refs, originals, generated, version = reference_build(artifacts, receipt, report, reference)
    refs.extend(rust_build_inputs(artifacts, receipt, report, reference, rust))
    processes, libraries = runtime_processes(artifacts, report, row, slot, stage_c_libraries(reference))
    refs.extend(libraries)
    client = "c" if slot.direction == "C-to-Rust" else "rust"
    actors = (*dict.fromkeys(dht_daemon_roles(slot.direction).values()),
              *(f"{client}_{role}" for role in ("client", "put", "hello", "monitor")))
    binaries = [report["participants"][actor] for actor in actors]
    binaries.extend(originals[actor] for actor in actors if actor in originals)
    native = "rust_service" if slot.direction == "C-to-Rust" else "rust_client"
    return BuildProjection(tuple(refs), tuple(binaries), rust["compiler"], rust["actors"][native]["argv"],
                           rust["host"], generated, version, processes)


def verify(root, receipt):
    slot = RestartSlot.from_receipt(receipt)
    require_reference_origin(receipt)
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original DHT SQLite comparison")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, slot)
    require(artifacts.by_path == retained_records(artifacts, report, row, slot), "wrong frozen DHT SQLite artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    expected = project(artifacts, receipt, report, reference, rust, slot)
    require(receipt["processes"] == expected.processes, "DHT SQLite receipt process evidence differs from the original")
    validate_build(artifacts, receipt, expected, slot.identity["profile"])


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
        raise SystemExit(f"DHT SQLite evidence rejected: {error}")
