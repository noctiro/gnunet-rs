#!/usr/bin/env python3
"""Verify retained ARM explicit lifecycle observations on private Linux Unix sockets."""

import argparse
import configparser
from pathlib import Path
import re
from typing import NamedTuple

from arm_lifecycle_build import (
    PROFILE, RUST_TARGETS, build_requirements, check_libraries, staged_libraries, validate_build,
)
from reference.daemon_compare.arm_contract import ACTORS, ARM_CHECKS
from reference.statistics_storage_probe import (
    CONFIRM, COUNTER, DISCONNECT, END, GET, MAX_OBSERVATION_BYTES, PERSISTENT,
    frame, header_only, names, update, value,
)
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "arm.explicit-lifecycle:case:1"
ADAPTER = "arm-explicit-lifecycle-linux"
RUN_KIND = "official-c-arm-daemon-ipc"
RUN_PROFILE = "arm"
CONFIG = "arm.conf"
CHECKPOINTS = ("ready_images", "pre_stop_images")
# siginfo.si_code for WEXITED on Linux, including when verified on another OS.
CLD_EXITED = 1


class Command(NamedTuple):
    name: str
    options: tuple[str, ...] = ()
    listed_status: bytes = b""


LIST, START, STOP, SHUTDOWN = ("-a", "-I"), ("-i", "statistics"), ("-k", "statistics"), ("-e",)
COMMANDS = (
    Command("initial-arm"),
    Command("initial-list", LIST, b"stopped"),
    Command("initial-start", START),
    Command("initial-start-list", LIST, b"started"),
    Command("stop", STOP),
    Command("after-stop-list", LIST, b"finished"),
    Command("restart-child", START),
    Command("restart-child-list", LIST, b"started"),
    Command("initial-shutdown", SHUTDOWN),
    Command("restarted-arm"),
    Command("restarted-list", LIST, b"stopped"),
    Command("restarted-start", START),
    Command("restarted-start-list", LIST, b"started"),
    Command("restarted-shutdown", SHUTDOWN),
)
MANAGERS = tuple(command.name for command in COMMANDS if not command.options)
CLIENTS = tuple(command.name for command in COMMANDS if command.options)


class ManagedChild(NamedTuple):
    name: str
    manager: str
    retirement: str
    readback: str


CHILDREN = (
    ManagedChild("initial-start", "initial-arm", "stop", "initial"),
    ManagedChild("restart-child", "initial-arm", "initial-shutdown", "after-child-restart"),
    ManagedChild("restarted-start", "restarted-arm", "restarted-shutdown", "restarted"),
)


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def check_report(report, direction, actors, kind, profile):
    participants = report["participants"]
    directions = report["directions"]
    statuses = {item["status"] for item in directions.values()}
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == kind and report["reference_profile"] == profile
            and directions.keys() == actors.keys() and "failure" not in report
            and participants.keys() == {role for roles in actors.values() for role in roles if role is not None}
            and len({ref["path"] for ref in participants.values()}) == len(participants)
            and len({ref["sha256"] for ref in participants.values()}) == len(participants)
            and all(re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) and absolute(ref["path"])
                    for ref in participants.values())
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid original ARM comparison result")
    row = directions[direction]
    require(row["status"] == "passed" and "failure" not in row and statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed"),
            "selected ARM direction or original comparison did not complete")
    return row


def run_records(report, direction):
    row = check_report(report, direction, ACTORS, RUN_KIND, RUN_PROFILE)
    _, manager, service, _ = ACTORS[direction]
    expected_images = dict.fromkeys(MANAGERS, manager) | {item.name: service for item in CHILDREN}
    require(row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True
            and tuple(item["name"] for item in row["commands"]) == tuple(command.name for command in COMMANDS)
            and tuple(item["start"] for item in row["children"]) == tuple(child.name for child in CHILDREN)
            and row["linux_image_capture"] == {
                "status": "matched", "matched": expected_images,
                "unobserved_one_shot": list(CLIENTS), "failures": [],
            }, "incomplete ARM process set, live capture or cleanup")
    return row


def direction_ref(direction, ref):
    path = ref["path"]
    require(Path(path).name == path and path not in ("", ".", ".."), "invalid original ARM artifact path")
    return {**ref, "path": f"{direction}/{path}"}


def command_log(command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original ARM command log")
    return {"path": name, "sha256": command[channel + "_sha256"]}


def retained_records(artifacts, report, row, direction, *, managers=MANAGERS):
    refs = [reference_record(report), direction_ref(direction, row["configuration"])]
    for role, target in RUST_TARGETS.items():
        log = report["rust_build"][role]
        require(log["path"] == f"{target.program}.cargo.jsonl", "wrong retained original ARM Cargo log")
        refs.append(log)
    for index, command in enumerate(row["commands"], start=1):
        refs.extend(direction_ref(direction, command_log(command, index, stream)) for stream in ("stdout", "stderr"))
    for item in [*(command for command in row["commands"] if command["name"] in managers), *row["children"]]:
        for phase in CHECKPOINTS:
            for mapping in item[phase]["mapped_files"]:
                ref = mapping["artifact"]
                require(re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is not None
                        and ref["path"] == "runtime-images/" + ref["sha256"], "wrong retained ARM mapping path")
                refs.append(ref)
    retained = {}
    for ref in refs:
        path = artifacts.run_ref(ref)["path"]
        require(retained.setdefault(path, ref["sha256"]) == ref["sha256"], "conflicting ARM observation artifacts")
    return retained


def check_configuration(raw, runtime, config, service, helper, *, on_demand=False):
    sockets = [str(runtime / name) for name in ("arm.sock", "statistics.sock")]
    require(runtime.parent.as_posix() == "/tmp" and runtime.name.startswith("gn-arm-")
            and all(len(path.encode("utf-8")) < 108 for path in sockets), "wrong private ARM runtime endpoint")
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read_string(raw.decode("utf-8"))
    except (configparser.Error, UnicodeError) as error:
        raise ValueError("invalid private ARM configuration") from error
    activation, explicit = ("YES", "NO") if on_demand else ("NO", "YES")
    expected = {
        "PATHS": {"gnunet_home": str(runtime), "gnunet_runtime_dir": str(runtime), "defaultconfig": str(config)},
        "arm": {"unixpath": sockets[0], "port": "0", "hostname": "localhost",
                "start_system_services": "NO", "start_user_services": "YES", "global_prefix": "", "global_postfix": ""},
        "statistics": {"type": "GNUNET", "binary": service, "config": str(config), "run_per_user": "YES",
                       "immediate_start": "NO", "start_on_demand": activation, "noarmbind": explicit,
                       "disable_socket_forwarding": explicit, "unixpath": sockets[1],
                       "database": str(runtime / "statistics.dat"), "port": "0", "hostname": "localhost",
                       "unix_match_uid": "YES", "unix_match_gid": "NO"},
    }
    if helper is not None:
        expected["arm-rust"] = {"spawn_helper": helper}
    require(not cfg.defaults() and {name: dict(cfg[name]) for name in cfg.sections()} == expected,
            "configuration does not isolate ARM lifecycle to owned Unix sockets")


def check_command(command, argv, config_ref, *, one_shot):
    require(command["argv"] == argv and command["configuration"] == config_ref and successful(command)
            and command["owned_process_group"] is True and command["diagnostic"] is False
            and command["one_shot"] is one_shot and not any(key in command for key in (
                "launch_failure", "interrupted", "forced_kill", "forced_cleanup", "stop_signal",
                "deferred_signals", "inherited_fds", "stdin",
            )) and (command.get("timed_out") is False if one_shot else "timed_out" not in command),
            "unclean or unexpected original ARM command: " + command["name"])


def check_actor_images(artifacts, item, role, participants, argv, staged, used_libraries):
    ready, final = (item[phase] for phase in CHECKPOINTS)
    require(ready == final and ready["argv"] == argv, "ARM actor arguments or mappings drifted")
    result = check_images(artifacts, ready, participants[role])
    used_libraries.update(check_libraries(ready["mapped_files"][1:], staged, role))
    return result


def manager_result(command, binary, dependencies):
    return {"role": command["name"], "argv": command["argv"], "binary": binary,
            "binary_before": binary["sha256"], "binary_after": binary["sha256"],
            "loaded_files_before": dependencies, "loaded_files_after": dependencies,
            "exit_code": command["exit_code"], "termination": "exited"}


def check_readback(transcript, peer, *, initialize):
    expected = [(frame(GET, names(COUNTER)), (value(COUNTER, True), header_only(END))),
                (frame(DISCONNECT), (header_only(CONFIRM),))]
    if initialize:
        expected.insert(0, (update(COUNTER, PERSISTENT), ()))
    exchanges = transcript["exchanges"]
    require(transcript["peer"] == peer and len(exchanges) == len(expected),
            "uncorrelated ARM STATISTICS part of the persistent readback")
    for exchange, (sent, validate) in zip(exchanges, expected):
        received = exchange["received"]
        require(exchange["sent"] == sent.hex() and len(received) == len(validate), "wrong ARM STATISTICS frame sequence")
        for wire, check in zip(received, validate):
            require(isinstance(wire, str) and 0 < len(wire) <= MAX_OBSERVATION_BYTES * 2,
                    "oversized or missing ARM STATISTICS response")
            data = bytes.fromhex(wire)
            require(data.hex() == wire and check(data), "wrong ARM STATISTICS readback value or terminator")


def require_runtime(artifacts, report, row, direction, staged):
    participants = report["participants"]
    client_role, manager_role, service_role, helper_role = ACTORS[direction]
    service = participants[service_role]["path"]
    helper = participants[helper_role]["path"] if helper_role is not None else None
    config_ref = row["configuration"]
    config = absolute(row["commands"][0]["argv"][2])
    require(config_ref["path"] == CONFIG and config.parts[-2:] == (direction, CONFIG), "wrong original ARM configuration location")
    check_configuration(artifacts.observed(direction_ref(direction, config_ref)),
                        absolute(row["owned_runtime"]), config, service, helper)
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and all(item["passed"] is True for item in checks.values())
            and checks.keys() == ARM_CHECKS | {name + "-exit" for name in CLIENTS}, "incomplete or unsuccessful ARM lifecycle checks")
    commands = {command["name"]: command for command in row["commands"]}
    pids = [item["pid"] for item in (*commands.values(), *row["children"])]
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids), "invalid original ARM process identities")
    used_libraries = {}

    def observed(name, expected):
        require(checks[name]["observation"] == expected, "wrong original ARM observation: " + name)

    def images(item, role, argv):
        return check_actor_images(artifacts, item, role, participants, argv, staged, used_libraries)

    results = []
    for index, plan in enumerate(COMMANDS, start=1):
        name = plan.name
        command = commands[name]
        client = bool(plan.options)
        argv = [participants[client_role if client else manager_role]["path"], "-c", str(config), "-L", "ERROR"]
        if client:
            argv.extend(("-q", "-T", "5s", *plan.options))
        check_command(command, argv, config_ref, one_shot=client)
        stdout, _ = (artifacts.observed(direction_ref(direction, command_log(command, index, channel)))
                     for channel in ("stdout", "stderr"))
        if client:
            require(all(phase not in command for phase in CHECKPOINTS), "one-shot ARM client was not observed live")
            observed(name + "-exit", {"actual": 0, "expected": 0})
            expected = (b"statistics (binary='" + service.encode("utf-8") + b"', status=" + plan.listed_status + b")\n"
                        if plan.listed_status else b"")
            require(stdout == expected, "wrong retained ARM client output: " + name)
            if plan.listed_status:
                observed(name + "-status", stdout.decode("utf-8"))
            continue
        generation = name.removesuffix("-arm")
        observed(name + "-listening", {"pid": command["pid"], "uid": uid})
        observed(generation + "-shutdown-arm-exit", {"code": CLD_EXITED, "status": 0})
        binary, dependencies = images(command, manager_role, argv)
        results.append(manager_result(command, binary, dependencies))

    transcripts = row["statistics"]
    require(transcripts.keys() == {epoch.readback for epoch in CHILDREN}, "wrong ARM STATISTICS readback epochs")
    for epoch, child in zip(CHILDREN, row["children"]):
        parent = commands[epoch.manager]["pid"]
        require(child["start"] == epoch.name and child["parent"] == parent and child["uid"] == uid
                and child["retired_by"] == epoch.retirement and child["executable"] == service
                and child["configuration"] == config_ref and "exit_code" not in child and "termination" not in child,
                "wrong ARM managed STATISTICS child lifecycle: " + epoch.name)
        peer = {"pid": child["pid"], "uid": uid}
        observed(epoch.name + "-managed-child", {**peer, "ppid": parent})
        images(child, service_role, [service, "-c", str(config)])
        mapped = child[CHECKPOINTS[0]]["mapped_files"][0]
        observed(epoch.name + "-managed-executable", {"pid": child["pid"], "device": mapped["device"], "inode": mapped["inode"]})
        check_readback(transcripts[epoch.readback], peer, initialize=epoch.readback == "initial")
    # The original pidfd retirement checks cover child liveness, not wait status.
    return results, list(used_libraries.values())


def statistics_record(receipt):
    records = [ref for ref in receipt["build"]["inputs"]
               if Path(ref["path"]).parts[-2:] == ("C-to-Rust", "build-result.json")]
    forward = receipt["direction"] == "C-to-Rust"
    require(len(records) == int(forward), "missing, repeated or unrelated native STATISTICS build")
    return records[0] if forward else None


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in ACTORS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed ARM slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original ARM result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen ARM artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    record = statistics_record(receipt)
    watch = (record, decode(artifacts.read(record))) if record is not None else None
    processes, mapped = require_runtime(artifacts, report, row, direction, staged_libraries(reference))
    require(receipt["processes"] == processes, "receipt differs from the original ARM manager observations")
    requirements = build_requirements(artifacts, receipt, report, reference, rust, watch, mapped)
    validate_build(artifacts, receipt, requirements)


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
        raise SystemExit(f"ARM evidence rejected: {error}")
