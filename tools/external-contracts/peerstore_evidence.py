#!/usr/bin/env python3
"""Verify replacement, monitor, iteration and original SQLite recovery on Linux."""

import argparse
from pathlib import Path
import re

from peerstore_build import (
    PROFILE, PROBE, PROBE_BUILD, build_requirements, check_libraries, library_files, validate_build,
)
from reference.daemon_compare.peerstore_contract import (
    ACTORS, CHECKPOINTS, CLIENTS, CONFIG, DIRECTIONS, RUNTIME_PREFIX, RUST_READY, RUST_TARGETS,
    SERVICES, SOCKET, configuration, database_file, expected_checks, image_coverage,
)
from reference.daemon_compare.sqlite_witness import MAGIC
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "peerstore.store-monitor-recovery:case:1"
ADAPTER = "peerstore-sqlite-recovery-linux"
RUN_KIND = "official-c-peerstore"
ROLES = {role for pair in DIRECTIONS.values() for role in pair}
UNCLEAN = ("launch_failure", "interrupted", "forced_kill", "forced_cleanup", "timed_out",
           "deferred_signals", "inherited_fds", "stdin")


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, direction):
    participants, rows = report["participants"], report["directions"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RUN_KIND and report["reference_profile"] == "peerstore"
            and rows.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == ROLES
            and len({ref["path"] for ref in participants.values()}) == len(ROLES)
            and len({ref["sha256"] for ref in participants.values()}) == len(ROLES)
            and all(absolute(ref["path"]) and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"])
                    for ref in participants.values())
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and report["c_client_build"]["path"] == PROBE_BUILD
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid original PEERSTORE comparison result")
    statuses = {row["status"] for row in rows.values()}
    row = rows[direction]
    require(statuses <= {"passed", "failed"} and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["status"] == "passed" and "failure" not in row and row["cleanup_errors"] == []
            and row["owned_runtime_removed"] is True
            and tuple(command["name"] for command in row["commands"]) == ACTORS
            and row["linux_image_capture"] == image_coverage(direction),
            "incomplete PEERSTORE actor set, live capture or cleanup")
    return row


def direction_ref(direction, ref):
    name = ref["path"]
    require(Path(name).name == name and name not in ("", ".", ".."), "invalid PEERSTORE actor artifact path")
    return {**ref, "path": f"{direction}/{name}"}


def log_ref(direction, command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original PEERSTORE command log")
    return direction_ref(direction, {"path": name, "sha256": command[channel + "_sha256"]})


def retained_records(artifacts, report, row, direction):
    refs = [reference_record(report), direction_ref(direction, row["configuration"]), *report["rust_build"].values()]
    if DIRECTIONS[direction][0] == "c_client":
        refs.append(report["c_client_build"])
    for index, command in enumerate(row["commands"], start=1):
        refs.extend(log_ref(direction, command, index, channel) for channel in ("stdout", "stderr"))
        if command["name"] in SERVICES:
            refs.extend(item["artifact"] for phase in CHECKPOINTS for item in command[phase]["mapped_files"])
    retained = {}
    for ref in refs:
        name = artifacts.run_ref(ref)["path"]
        require(retained.setdefault(name, ref["sha256"]) == ref["sha256"], "conflicting PEERSTORE observations")
    return retained


def check_database(checks, database):
    original = checks["configured-storage-is-sqlite"]["observation"]
    reopened = checks["restarted-original-sqlite-database"]["observation"]
    require(original == reopened and original["path"] == str(database) and original["header"] == MAGIC.hex()
            and len(original["device"]) == 2 and all(type(num) is int and num >= 0 for num in original["device"])
            and type(original["inode"]) is int and original["inode"] > 0,
            "restarted PEERSTORE used a different SQLite file")


def check_client(command, name, checks, stdout, epoch):
    require(stdout == CLIENTS[name][1], "PEERSTORE client returned different bytes: " + name)
    require(all(phase not in command for phase in CHECKPOINTS), "one-shot PEERSTORE caller claims live images")
    require(checks[name + "-original-service-alive"]["observation"] == {"pid": epoch},
            "PEERSTORE operation observed the wrong service epoch: " + name)


def require_runtime(artifacts, report, row, direction, staged):
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and checks.keys() == expected_checks(direction)
            and all(item["passed"] is True for item in checks.values()), "incomplete PEERSTORE operation checks")
    participants = report["participants"]
    client, service = DIRECTIONS[direction]
    runtime = absolute(row["owned_runtime"])
    database, socket = database_file(runtime, direction), runtime / SOCKET
    probe = absolute(participants["c_client"]["path"])
    require(probe.parts[-2:] == Path(PROBE).parts, "wrong original PEERSTORE C probe location")
    cfg = probe.parent.parent / direction / CONFIG
    require(runtime.parent.as_posix() == "/tmp" and runtime.name.startswith(RUNTIME_PREFIX)
            and len(str(socket).encode()) < 108 and row["configuration"]["path"] == CONFIG
            and artifacts.observed(direction_ref(direction, row["configuration"])) == configuration(runtime, database).encode(),
            "wrong original private PEERSTORE configuration")
    check_database(checks, database)
    pids = [command["pid"] for command in row["commands"]]
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids), "invalid original PEERSTORE process identities")

    processes, official, epoch = [], {}, None
    for index, command in enumerate(row["commands"], start=1):
        name = command["name"]
        serving = name in SERVICES
        actor = service if serving else client
        configured = actor != "rust_client"
        options = ["-c", str(cfg), "-L", "ERROR"] if configured else [str(socket)]
        argv = [participants[actor]["path"], *options, *(() if serving else CLIENTS[name][0])]
        require(command["argv"] == argv and command.get("configuration") == (row["configuration"] if configured else None)
                and command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is (not serving) and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if serving else None)
                and not any(command.get(flag) for flag in UNCLEAN), "unclean or wrong PEERSTORE actor: " + name)
        stdout = artifacts.observed(log_ref(direction, command, index, "stdout"))
        exit_check = "-graceful-exit" if serving else "-exit"
        require(checks[name + exit_check]["observation"] == {"actual": 0, "expected": 0},
                "wrong observed PEERSTORE exit: " + name)
        if not serving:
            check_client(command, name, checks, stdout, epoch)
            continue
        epoch = command["pid"]
        require(checks[name + "-owns-listener"]["observation"] == {"pid": epoch, "uid": uid},
                "wrong PEERSTORE listener owner: " + name)
        if actor == "rust_service":
            ready_line = RUST_READY.decode().rstrip("\n")
            require(checks[name + "-initialized-stdout"]["observation"] == {"owned_pid": epoch, "line": ready_line}
                    and RUST_READY in stdout.splitlines(keepends=True), "wrong initialized Rust PEERSTORE service")
        ready, pre_stop = (command[phase] for phase in CHECKPOINTS)
        require(ready == pre_stop and ready["argv"] == argv, "PEERSTORE service image or arguments changed")
        binary, dependencies = check_images(artifacts, ready, participants[actor])
        official.update(check_libraries(ready["mapped_files"][1:], staged, actor))
        processes.append({"role": name, "argv": argv, "binary": binary, "binary_before": binary["sha256"],
                          "binary_after": binary["sha256"], "loaded_files_before": dependencies,
                          "loaded_files_after": dependencies, "exit_code": command["exit_code"], "termination": "exited"})
    return processes, list(official.values())


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in DIRECTIONS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed PEERSTORE slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original PEERSTORE result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen PEERSTORE artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    staged, aliases = library_files(reference)
    processes, mapped = require_runtime(artifacts, report, row, direction, staged)
    require(receipt["processes"] == processes, "receipt differs from original PEERSTORE service observations")
    expected = build_requirements(artifacts, receipt, report, reference, rust, direction, mapped, aliases)
    validate_build(artifacts, receipt, expected)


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
        raise SystemExit(f"PEERSTORE evidence rejected: {error}")
