#!/usr/bin/env python3
"""Verify that normal STATISTICS clients trigger Linux ARM socket activation."""

import argparse
import configparser
from pathlib import Path

from arm_lifecycle_build import BuildProfile, C_TARGETS, staged_libraries, validate_build
from arm_lifecycle_build import build_requirements as native_build_requirements
from arm_lifecycle_evidence import (
    CHECKPOINTS, CLD_EXITED, CONFIG, check_actor_images, check_command, check_configuration, check_report,
    command_log, direction_ref, manager_result, reference_record,
)
from arm_lifecycle_evidence import retained_records as lifecycle_records
from reference.daemon_compare.arm_activation_contract import (
    ACTORS, CHECKS, CLIENTS, COMMANDS, GENERATIONS, MANAGERS, REFERENCE_PROFILE, RUN_KIND, command_names,
)
from reference.statistics_storage_probe import COUNTER, SUBSYSTEM
from resolver_forward_hosts import absolute
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "startup.service-activation:case:1"
PROFILE = "arm-private-unix-on-demand"
ADAPTER = "arm-activation-linux"
BUILD_KIND = "local-arm-activation-rust-build"
BUILD = BuildProfile(PROFILE, BUILD_KIND, ACTORS, C_TARGETS | {
    "c_statistics_client": (None, "client", "src/cli/statistics/gnunet-statistics", "bin"),
}, {"C-to-Rust": "rust_statistics", "Rust-to-C": "rust_statistics_client"})


def build_requirements(artifacts, receipt, report, reference, rust, watch, mapped):
    return native_build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, profile=BUILD)


def run_records(report, direction):
    row = check_report(report, direction, ACTORS, RUN_KIND, REFERENCE_PROFILE)
    actor = ACTORS[direction]
    triggers = tuple(f"{generation}-trigger" for generation in GENERATIONS)
    matched = dict.fromkeys(MANAGERS, actor.manager) | dict.fromkeys(triggers, actor.statistics_service)
    require(row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True
            and tuple(item["name"] for item in row["commands"]) == COMMANDS
            and tuple(item["start"] for item in row["children"]) == triggers
            and row["linux_image_capture"] == {"status": "matched", "matched": matched,
                                               "unobserved_one_shot": list(CLIENTS), "failures": []},
            "incomplete or uncorrelated ARM activation actors")
    return row


def retained_records(artifacts, report, row, direction):
    return lifecycle_records(artifacts, report, row, direction, managers=MANAGERS)


def listener_fields(item):
    require(type(item["inode"]) is int and item["inode"] > 0 and isinstance(item["fds"], list) and item["fds"]
            and all(type(fd) is int and fd >= 0 for fd in item["fds"])
            and item["fds"] == sorted(set(item["fds"])), "wrong original Linux listener inode or descriptors")


def require_inheritance(dormant, child, manager_pid, uid):
    listener_fields(dormant)
    listener_fields(child)
    require(dormant["pid"] == manager_pid and dormant["children"] == []
            and child["parent"] == manager_pid and child["uid"] == uid
            and child["inode"] == dormant["inode"], "managed child did not inherit the dormant ARM listener")


def require_runtime(artifacts, report, row, direction, staged):
    participants, actor = report["participants"], ACTORS[direction]
    service = participants[actor.statistics_service]["path"]
    helper = participants[actor.helper]["path"] if actor.helper is not None else None
    config_ref = row["configuration"]
    config = absolute(row["commands"][0]["argv"][2])
    require(config_ref["path"] == CONFIG and config.parts[-2:] == (direction, CONFIG),
            "wrong original ARM activation configuration location")
    check_configuration(artifacts.observed(direction_ref(direction, config_ref)), absolute(row["owned_runtime"]),
                        config, service, helper, on_demand=True)
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and checks.keys() == CHECKS
            and all(check["passed"] is True for check in checks.values()), "incomplete ARM activation checks")
    commands = {item["name"]: (index, item) for index, item in enumerate(row["commands"], start=1)}
    pids = [item["pid"] for item in (*row["commands"], *row["children"])]
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(pids) == len(set(pids)), "invalid original ARM activation process identities")
    processes, libraries = [], {}
    value = f"{COUNTER[1]:16}\n".encode()

    def observed(name, expected):
        require(checks[name]["observation"] == expected, "wrong original ARM activation observation: " + name)

    def check_one(name, role, options, stdout, output_check=None):
        index, item = commands[name]
        argv = [participants[role]["path"], "-c", str(config), "-L", "ERROR", *options]
        one_shot = stdout is not None
        check_command(item, argv, config_ref, one_shot=one_shot)
        raw, _ = (artifacts.observed(direction_ref(direction, command_log(item, index, channel)))
                  for channel in ("stdout", "stderr"))
        if one_shot:
            require(raw == stdout and all(phase not in item for phase in CHECKPOINTS),
                    "unexpected ARM activation client output or images: " + name)
            observed(name + "-exit", {"actual": 0, "expected": 0})
            if output_check is not None:
                observed(name + output_check, raw.decode("utf-8"))
        return item

    def list_service(name, status):
        check_one(name, actor.arm_client, ("-q", "-T", "5s", "-a", "-I"),
                  f"statistics (binary='{service}', status={status})\n".encode(), "-status")

    def statistic(name, stdout, *options):
        check_one(name, actor.statistics_client, ("-s", SUBSYSTEM.decode(), "-n", COUNTER[0].decode(), *options),
                  stdout, "-output")

    for generation, child in zip(GENERATIONS, row["children"], strict=True):
        names = command_names(generation)
        manager, dormant, trigger, active, *tail = names
        owner = check_one(manager, actor.manager, (), None)
        binary, dependencies = check_actor_images(artifacts, owner, actor.manager, participants, owner["argv"], staged,
                                                  libraries)
        processes.append(manager_result(owner, binary, dependencies))
        observed(manager + "-listening", {"pid": owner["pid"], "uid": uid})
        list_service(dormant, "stopped")
        statistic(trigger, b"" if generation == "initial" else value, "-q")
        require_inheritance(checks[generation + "-dormant-listener"]["observation"], child, owner["pid"], uid)
        check_actor_images(artifacts, child, actor.statistics_service, participants, [service, "-c", str(config)],
                           staged, libraries)
        mapped = child[CHECKPOINTS[0]]["mapped_files"][0]
        require(child["start"] == trigger and child["executable"] == service and child["configuration"] == config_ref
                and child["retired_by"] == tail[-1] and child["device"] == mapped["device"]
                and child["executable_inode"] == mapped["inode"] and "exit_code" not in child
                and "termination" not in child, "wrong original accepting STATISTICS child")
        observed(generation + "-inherited-listener", {key: child[key] for key in (
            "pid", "uid", "parent", "fds", "inode", "device", "executable_inode",
        )})
        list_service(active, "started")
        if generation == "initial":
            write, read, _ = tail
            statistic(write, b"", "-p", str(COUNTER[1]))
            statistic(read, value, "-q")
        shutdown = tail[-1]
        check_one(shutdown, actor.arm_client, ("-q", "-T", "5s", "-e"), b"")
        observed(shutdown + "-arm-exit", {"code": CLD_EXITED, "status": 0})
    return processes, list(libraries.values())


def statistics_record(receipt):
    records = [ref for ref in receipt["build"]["inputs"]
               if Path(ref["path"]).parts[-2:] in {(direction, "build-result.json") for direction in ACTORS}]
    require(len(records) == 1 and Path(records[0]["path"]).parent.name == receipt["direction"],
            "missing, repeated or unrelated native STATISTICS build")
    return records[0]


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in ACTORS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed ARM activation slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original ARM activation result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong ARM activation artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    record = statistics_record(receipt)
    watch = record, decode(artifacts.read(record))
    processes, mapped = require_runtime(artifacts, report, row, direction, staged_libraries(reference))
    require(receipt["processes"] == processes, "receipt differs from the original ARM activation managers")
    validate_build(artifacts, receipt, build_requirements(artifacts, receipt, report, reference, rust, watch, mapped))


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
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, configparser.Error) as error:
        raise SystemExit(f"ARM activation evidence rejected: {error}")
