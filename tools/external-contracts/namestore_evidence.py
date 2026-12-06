#!/usr/bin/env python3
"""Verify private NAMESTORE record lifecycle and original SQLite recovery on Linux."""

import argparse
from pathlib import Path
import re

from namestore_build import (
    C_TARGETS, PROFILE, SHA256, Build, check_libraries, library_files, reference_build, rust_build_inputs,
    validate_build,
)
from reference.daemon_compare.namestore_contract import (
    ACTORS, CHECKPOINTS, CLIENTS, CONFIG, DIRECTIONS, EPOCHS, RUNTIME_PREFIX, RUST_TARGETS, ZONE_CREATE,
    arguments, configuration, database_file, exact_recordlines, expected_checks, image_coverage, service_roles,
    socket_file,
)
from reference.daemon_compare.sqlite_witness import MAGIC
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "namestore.private-records-recovery:case:1"
ADAPTER = "namestore-sqlite-recovery-linux"
RUN_KIND = "official-c-namestore"
OPERATIONS = {operation.name: operation for operation in (ZONE_CREATE, *CLIENTS)}
UNCLEAN = ("launch_failure", "interrupted", "forced_kill", "forced_cleanup", "deferred_signals", "inherited_fds", "stdin")


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, direction):
    participants, rows = report["participants"], report["directions"]
    roles = C_TARGETS.keys() | RUST_TARGETS.keys()
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RUN_KIND and report["reference_profile"] == "namestore"
            and rows.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == roles
            and len({ref["path"] for ref in participants.values()}) == len(roles)
            and len({ref["sha256"] for ref in participants.values()}) == len(roles)
            and all(absolute(ref["path"]) and SHA256.fullmatch(ref["sha256"]) for ref in participants.values())
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]), "invalid original NAMESTORE comparison")
    statuses = {row["status"] for row in rows.values()}
    row = rows[direction]
    runtimes = [record["owned_runtime"] for record in rows.values() if "owned_runtime" in record]
    require(statuses <= {"passed", "failed"} and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["status"] == "passed" and "failure" not in row and row["cleanup_errors"] == []
            and row["owned_runtime_removed"] is True and len(runtimes) == len(set(runtimes))
            and tuple(command["name"] for command in row["commands"]) == ACTORS
            and row["linux_image_capture"] == image_coverage(direction),
            "incomplete NAMESTORE actors, live capture, or private runtime cleanup")
    return row


def config_ref(direction, config):
    require(config["path"] == CONFIG, "invalid retained NAMESTORE configuration name")
    return {"path": f"{direction}/{CONFIG}", "sha256": config["sha256"]}


def log_ref(direction, command, index, stream):
    name = f"{index:02d}-{command['name']}.{stream}"
    require(command[stream] == name, "uncorrelated original NAMESTORE command log")
    return {"path": f"{direction}/{name}", "sha256": command[stream + "_sha256"]}


def retained_records(artifacts, report, row, direction):
    refs = [reference_record(report), config_ref(direction, row["configuration"]), *report["rust_build"].values()]
    services = service_roles(direction)
    for index, command in enumerate(row["commands"], 1):
        refs.extend(log_ref(direction, command, index, stream) for stream in ("stdout", "stderr"))
        if command["name"] in services:
            refs.extend(item["artifact"] for phase in CHECKPOINTS for item in command[phase]["mapped_files"])
    retained = {}
    for ref in refs:
        path = artifacts.run_ref(ref)["path"]
        require(retained.setdefault(path, ref["sha256"]) == ref["sha256"], "conflicting NAMESTORE observations")
    return retained


def check_database(checks, database, pids):
    original = checks["configured-database-is-sqlite"]["observation"]
    reopened = checks["restarted-original-sqlite-database"]["observation"]
    require(original == reopened and original.keys() == {"path", "header", "device", "inode"}
            and original["path"] == str(database) and original["header"] == MAGIC.hex()
            and len(original["device"]) == 2 and all(type(value) is int and value >= 0 for value in original["device"])
            and type(original["inode"]) is int and original["inode"] > 0,
            "restarted NAMESTORE used a different SQLite file")
    for _, name in EPOCHS:
        require(checks[name + "-opens-sqlite"]["observation"] == {**original, "owned_pid": pids[name]},
                "original SQLite file was not opened by its NAMESTORE process: " + name)


def check_client(command, operation, checks, stdout, epoch):
    name = operation.name
    require(all(phase not in command for phase in CHECKPOINTS), "one-shot NAMESTORE caller claims live images")
    require(checks[name + "-original-services-alive"]["observation"] == epoch,
            "NAMESTORE operation observed the wrong service epoch: " + name)
    if operation.records is not None:
        require(len(stdout) <= 4096 and exact_recordlines(stdout, operation.records),
                "NAMESTORE listing returned different records: " + name)


def require_runtime(artifacts, report, row, direction, staged):
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and checks.keys() == expected_checks()
            and all(item["passed"] is True for item in checks.values()), "incomplete NAMESTORE operation checks")
    runtime, config = absolute(row["owned_runtime"]), row["configuration"]
    config_path = absolute(row["commands"][0]["argv"][2])
    require(runtime.parent.as_posix() == "/tmp" and re.fullmatch(re.escape(RUNTIME_PREFIX) + r"[a-z0-9_]+", runtime.name)
            and all(len(str(socket_file(runtime, name)).encode()) < 108 for name in EPOCHS[0])
            and config_path.parts[-2:] == (direction, CONFIG)
            and artifacts.observed(config_ref(direction, config)) == configuration(runtime).encode(),
            "wrong original private NAMESTORE configuration")
    pids = {command["name"]: command["pid"] for command in row["commands"]}
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids.values())
            and len(set(pids.values())) == len(row["commands"]), "invalid original NAMESTORE process identities")
    check_database(checks, database_file(runtime), pids)

    participants = report["participants"]
    services = service_roles(direction)
    caller, _ = DIRECTIONS[direction]
    options = ["-c", str(config_path), "-L", "ERROR"]
    processes, official, epoch = [], {}, {}
    for index, command in enumerate(row["commands"], 1):
        name = command["name"]
        operation = OPERATIONS.get(name)
        serving = operation is None
        actor = services[name] if serving else caller + ("_identity_cli" if operation == ZONE_CREATE else "_client")
        participant = participants[actor]
        argv = [participant["path"], *options, *(() if serving else arguments(operation))]
        require(command["argv"] == argv and command["configuration"] == config
                and command["one_shot"] is (not serving) and command["owned_process_group"] is True
                and command["diagnostic"] is False and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if serving else None)
                and command.get("timed_out") is (None if serving else False)
                and all(flag not in command for flag in UNCLEAN), "wrong or unclean NAMESTORE command: " + name)
        stdout = artifacts.observed(log_ref(direction, command, index, "stdout"))
        artifacts.observed(log_ref(direction, command, index, "stderr"))
        exit_check = name + ("-graceful-exit" if serving else "-exit")
        require(checks[exit_check]["observation"] == {"actual": 0, "expected": 0}, "wrong observed exit: " + name)
        if not serving:
            check_client(command, operation, checks, stdout, epoch)
            continue
        pid = pids[name]
        epoch[name.removesuffix("-restarted") + "_pid"] = pid
        require(checks[name + "-owns-listener"]["observation"] == {"pid": pid, "uid": uid},
                "wrong NAMESTORE listener owner: " + name)
        ready, pre_stop = (command[phase] for phase in CHECKPOINTS)
        require(ready == pre_stop and ready["argv"] == argv, "NAMESTORE service image or arguments changed")
        binary, dependencies = check_images(artifacts, ready, participant)
        official.update(check_libraries(ready["mapped_files"][1:], staged, actor))
        processes.append({"role": name, "argv": argv, "binary": binary, "binary_before": binary["sha256"],
                          "binary_after": binary["sha256"], "loaded_files_before": dependencies,
                          "loaded_files_after": dependencies, "exit_code": 0, "termination": "exited"})
    return processes, list(official.values())


def project(artifacts, receipt, report, reference, rust, row, direction):
    refs, originals, generated, version = reference_build(artifacts, receipt, report, reference)
    refs.extend(rust_build_inputs(artifacts, receipt, report, reference, rust))
    processes, mapped = require_runtime(artifacts, report, row, direction, library_files(reference))
    caller, server = DIRECTIONS[direction]
    actors = (caller + "_client", caller + "_identity_cli", caller + "_identity_service", server + "_service")
    binaries = [report["participants"][actor] for actor in actors]
    binaries.extend(originals[actor] for actor in actors if actor in originals)
    native = "rust_service" if server == "rust" else "rust_client"
    build = Build([*refs, *mapped], binaries, rust["compiler"], rust["actors"][native]["argv"],
                  rust["host"], generated, version)
    return build, processes


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in DIRECTIONS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed NAMESTORE slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original NAMESTORE result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen NAMESTORE artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    build, processes = project(artifacts, receipt, report, reference, rust, row, direction)
    require(receipt["processes"] == processes, "receipt differs from original NAMESTORE service observations")
    validate_build(artifacts, receipt, build)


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
        raise SystemExit(f"NAMESTORE evidence rejected: {error}")
