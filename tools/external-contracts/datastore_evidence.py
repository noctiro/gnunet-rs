#!/usr/bin/env python3
"""Verify DATASTORE backup import and original SQLite recovery on private Linux IPC."""

import argparse
from pathlib import Path
import re

from datastore_build import (
    PROFILE, RUST_TARGETS, build_requirements, check_libraries, staged_libraries, validate_build,
)
from reference.daemon_compare.datastore_contract import (
    BACKUPS, CLIENTS as COMMANDS, CONFIG, DATASTORE_SERVICES, RUNTIME_PREFIX,
    SERVICE_ROLES, SQLITE_MAGIC, STATISTICS, configuration, database_file, expected_checks,
)
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "datastore.record-backup:case:1"
ADAPTER = "datastore-sqlite-backup-linux"
RUN_KIND = "official-c-datastore-sqlite"
DIRECTIONS = {
    "C-to-Rust": "c_client",
    "Rust-to-C": "rust_client",
}
CHECKPOINTS = ("ready_images", "pre_stop_images")
CLIENTS = {step.name: step for step in COMMANDS}
EMPTY, INSERT, STORED, RECOVERED = COMMANDS
DUMPS = (EMPTY, STORED, RECOVERED)
FIRST, RESTARTED = DATASTORE_SERVICES
ACTORS = (FIRST, EMPTY.name, INSERT.name, STORED.name, RESTARTED, RECOVERED.name)


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, direction):
    roles = set(DIRECTIONS.values()) | {actor for actors in SERVICE_ROLES.values() for actor in actors.values()}
    participants = report["participants"]
    directions = report["directions"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RUN_KIND and report["reference_profile"] == "datastore"
            and directions.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == roles
            and len({ref["path"] for ref in participants.values()}) == len(roles)
            and len({ref["sha256"] for ref in participants.values()}) == len(roles)
            and all(re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) and absolute(ref["path"])
                    for ref in participants.values())
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid original DATASTORE comparison result")
    row = directions[direction]
    statuses = {item["status"] for item in directions.values()}
    services = SERVICE_ROLES[direction]
    commands = (STATISTICS, *ACTORS) if STATISTICS in services else ACTORS
    require(row["status"] == "passed" and "failure" not in row and statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True
            and tuple(command["name"] for command in row["commands"]) == commands
            and row["linux_image_capture"] == {"status": "matched", "matched": services,
                                               "unobserved_one_shot": list(CLIENTS)},
            "incomplete DATASTORE actor set, live capture or cleanup")
    return row


def direction_ref(direction, ref):
    path = ref["path"]
    require(Path(path).name == path and path not in ("", ".", ".."), "invalid original DATASTORE artifact path")
    return {**ref, "path": f"{direction}/{path}"}


def command_log(command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original DATASTORE command log")
    return {"path": name, "sha256": command[channel + "_sha256"]}


def retained_records(artifacts, report, row, direction):
    checks = {check["name"]: check for check in row["checks"]}
    refs = [reference_record(report), direction_ref(direction, row["configuration"]),
            direction_ref(direction, row["fixture"])]
    refs.extend(direction_ref(direction, checks[step.name + "-exact-backup"]["observation"]) for step in DUMPS)
    refs.extend(report["rust_build"].values())
    for index, command in enumerate(row["commands"], start=1):
        refs.extend(direction_ref(direction, command_log(command, index, channel))
                    for channel in ("stdout", "stderr"))
        if command["name"] in SERVICE_ROLES[direction]:
            for phase in CHECKPOINTS:
                refs.extend(item["artifact"] for item in command[phase]["mapped_files"])
    retained = {}
    for ref in refs:
        name = artifacts.run_ref(ref)["path"]
        require(retained.setdefault(name, ref["sha256"]) == ref["sha256"], "conflicting DATASTORE observations")
    return retained


def check_backups(artifacts, direction, row, checks):
    files = [(INSERT, row["fixture"])]
    files.extend((step, checks[step.name + "-exact-backup"]["observation"]) for step in DUMPS)
    for step, ref in files:
        require(ref["path"] == step.filename, "wrong DATASTORE backup artifact: " + step.name)
        original = artifacts.observed(direction_ref(direction, ref))
        require(original == BACKUPS[step.filename], "DATASTORE backup bytes differ: " + step.filename)


def check_database(checks, database):
    before = checks["configured-database-is-sqlite"]["observation"]
    after = checks["restarted-original-sqlite-database"]["observation"]
    require(before == after and before["path"] == str(database) and before["header"] == SQLITE_MAGIC.hex()
            and len(before["device"]) == 2 and all(type(value) is int and value >= 0 for value in before["device"])
            and type(before["inode"]) is int and before["inode"] > 0, "restarted DATASTORE used a different SQLite file")


def require_runtime(artifacts, report, row, direction, staged):
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and checks.keys() == expected_checks(direction)
            and all(item["passed"] is True for item in checks.values()), "incomplete DATASTORE workflow checks")
    services, participants = SERVICE_ROLES[direction], report["participants"]
    client = DIRECTIONS[direction]
    config = absolute(row["commands"][0]["argv"][2])
    runtime = absolute(row["owned_runtime"])
    database = database_file(runtime, direction)
    require(runtime.parent.as_posix() == "/tmp" and runtime.name.startswith(RUNTIME_PREFIX)
            and len(str(runtime / "statistics.sock").encode()) < 108
            and row["configuration"]["path"] == CONFIG and config.parts[-2:] == (direction, CONFIG)
            and artifacts.observed(direction_ref(direction, row["configuration"])) == configuration(runtime, database).encode(),
            "wrong original private DATASTORE configuration")
    check_backups(artifacts, direction, row, checks)
    check_database(checks, database)
    pids = [command["pid"] for command in row["commands"]]
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids), "invalid original DATASTORE process identities")

    actors, official = [], {}
    for index, command in enumerate(row["commands"], start=1):
        name = command["name"]
        service = name in services
        actor = services[name] if service else client
        expected = [participants[actor]["path"], "-c", str(config), "-L", "ERROR"]
        if not service:
            step = CLIENTS[name]
            expected.extend((step.flag, "--file", str(config.parent / step.filename)))
        require(command["argv"] == expected and command["configuration"] == row["configuration"]
                and command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is (not service) and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if service else None)
                and not any(command.get(key) for key in ("launch_failure", "interrupted", "forced_kill",
                                                          "forced_cleanup", "timed_out", "deferred_signals",
                                                          "inherited_fds", "stdin")), "unclean DATASTORE actor: " + name)
        stdout, _ = (artifacts.observed(direction_ref(direction, command_log(command, index, channel)))
                     for channel in ("stdout", "stderr"))
        exit_check = "-graceful-exit" if service else "-exit"
        require(checks[name + exit_check]["observation"] == {"actual": 0, "expected": 0},
                "wrong observed DATASTORE exit: " + name)
        if not service:
            require(all(phase not in command for phase in CHECKPOINTS), "unobserved DATASTORE caller claims live images")
            continue
        require(checks[name + "-owns-listener"]["observation"] == {"pid": command["pid"], "uid": uid},
                "wrong DATASTORE listener owner: " + name)
        if actor == "rust_service":
            line = "READY datastore sqlite"
            require(checks[name + "-initialized-stdout"]["observation"] == {"owned_pid": command["pid"], "line": line}
                    and line.encode() in stdout.splitlines(), "wrong initialized Rust DATASTORE service")
        ready, pre_stop = (command[phase] for phase in CHECKPOINTS)
        require(ready == pre_stop and ready["argv"] == expected, "DATASTORE service images or arguments changed")
        binary, dependencies = check_images(artifacts, ready, participants[actor])
        official.update(check_libraries(ready["mapped_files"][1:], staged, actor))
        actors.append({"role": name, "argv": expected, "binary": binary, "binary_before": binary["sha256"],
                       "binary_after": binary["sha256"], "loaded_files_before": dependencies,
                       "loaded_files_after": dependencies, "exit_code": command["exit_code"], "termination": "exited"})
    return actors, list(official.values())


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in DIRECTIONS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed DATASTORE slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original DATASTORE result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen DATASTORE artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, mapped = require_runtime(artifacts, report, row, direction, staged_libraries(reference))
    require(receipt["processes"] == processes, "receipt differs from the original DATASTORE service observations")
    requirements = build_requirements(artifacts, receipt, report, reference, rust, direction, mapped)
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
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"DATASTORE evidence rejected: {error}")
