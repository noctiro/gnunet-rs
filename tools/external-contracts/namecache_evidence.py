#!/usr/bin/env python3
"""Verify private Linux NAMECACHE SQLite replacement and deletion across restarts."""

import argparse
from pathlib import Path
import re
from typing import NamedTuple

from namecache_build import (
    PROFILE, PROBE, PROBE_BUILD, build_requirements, check_libraries, library_files, validate_build,
)
from reference.daemon_compare.namecache_contract import (
    CHECKPOINTS, CONFIG, DIRECTIONS, FIRST, PROFILE as REFERENCE_PROFILE, REPLACEMENT, REQUESTS,
    RESTART_CHECKS, RUN_KIND, RUNTIME_PREFIX, RUST_TARGETS, SERVICES, SOCKET, configuration,
    database_file, expected_checks, expected_stdout,
)
from reference.daemon_compare.sqlite_witness import MAGIC
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


CASE = "namecache.sqlite-recovery:case:1"
ADAPTER = "namecache-sqlite-recovery-linux"
ROLES = {role for pair in DIRECTIONS.values() for role in pair}
UNCLEAN = ("launch_failure", "interrupted", "forced_kill", "forced_cleanup", "timed_out",
           "deferred_signals", "inherited_fds", "stdin")


class Actor(NamedTuple):
    name: str
    role: str
    mode: str | None = None
    blocks: tuple[str, ...] = ()
    verifies_service: bool = False


def actor_plan(direction):
    client, service = DIRECTIONS[direction]
    yield Actor("fixture", "c_client", "fixture", (FIRST, REPLACEMENT))
    for epoch, requests in zip(SERVICES, REQUESTS, strict=True):
        yield Actor(epoch, service)
        for name, mode, block in requests:
            yield Actor(name, client, mode, (block,), verifies_service=True)
            if client == "c_client" and mode == "miss":
                yield Actor(name + "-verified", "rust_client", mode, (block,))


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, direction):
    participants, rows = report["participants"], report["directions"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RUN_KIND and report["reference_profile"] == REFERENCE_PROFILE
            and rows.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == ROLES
            and len({ref["path"] for ref in participants.values()}) == len(ROLES)
            and len({ref["sha256"] for ref in participants.values()}) == len(ROLES)
            and all(absolute(ref["path"]) and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"])
                    for ref in participants.values())
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and report["c_client_build"]["path"] == PROBE_BUILD
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid original NAMECACHE comparison result")
    statuses = {row["status"] for row in rows.values()}
    row = rows[direction]
    plan = tuple(actor_plan(direction))
    require(statuses <= {"passed", "failed"} and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["status"] == "passed" and "failure" not in row and row["cleanup_errors"] == []
            and row["owned_runtime_removed"] is True
            and tuple(command["name"] for command in row["commands"]) == tuple(actor.name for actor in plan)
            and row["linux_image_capture"] == {
                "status": "matched", "matched": dict.fromkeys(SERVICES, DIRECTIONS[direction][1]),
                "unobserved_one_shot": [actor.name for actor in plan if actor.mode is not None],
            },
            "incomplete NAMECACHE actor set, live capture or cleanup")
    return row


def direction_ref(direction, ref):
    name = ref["path"]
    require(Path(name).name == name and name not in ("", ".", ".."), "invalid NAMECACHE actor artifact path")
    return {**ref, "path": f"{direction}/{name}"}


def log_ref(direction, command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original NAMECACHE command log")
    return direction_ref(direction, {"path": name, "sha256": command[channel + "_sha256"]})


def retained_records(artifacts, report, row, direction):
    refs = [reference_record(report), report["c_client_build"], *report["rust_build"].values()]
    refs.extend(direction_ref(direction, item) for item in (row["configuration"], *row["blocks"]))
    for index, command in enumerate(row["commands"], start=1):
        refs.extend(log_ref(direction, command, index, channel) for channel in ("stdout", "stderr"))
        if command["name"] in SERVICES:
            refs.extend(item["artifact"] for phase in CHECKPOINTS for item in command[phase]["mapped_files"])
    retained = {}
    for ref in refs:
        name = artifacts.run_ref(ref)["path"]
        require(retained.setdefault(name, ref["sha256"]) == ref["sha256"], "conflicting NAMECACHE observations")
    return retained


def check_database(checks, database):
    original = checks["configured-storage-is-sqlite"]["observation"]
    require(original.keys() == {"path", "header", "device", "inode"}
            and original["path"] == str(database) and original["header"] == MAGIC.hex()
            and isinstance(original["device"], list) and len(original["device"]) == 2
            and all(type(num) is int and num >= 0 for num in original["device"])
            and type(original["inode"]) is int and original["inode"] > 0,
            "invalid original NAMECACHE SQLite file")
    for _, identity in RESTART_CHECKS:
        witness = checks[identity]["observation"]
        require(witness == original and type(witness["inode"]) is int
                and all(type(num) is int for num in witness["device"]),
                "restarted NAMECACHE used a different SQLite file")
    return original


def require_runtime(artifacts, report, row, direction, staged):
    checks = {item["name"]: item for item in row["checks"]}
    require(len(checks) == len(row["checks"]) and checks.keys() == expected_checks(direction)
            and all(item["passed"] is True for item in checks.values()), "incomplete NAMECACHE operation checks")
    participants = report["participants"]
    runtime = absolute(row["owned_runtime"])
    socket = runtime / SOCKET
    probe = absolute(participants["c_client"]["path"])
    require(probe.parts[-2:] == Path(PROBE).parts, "wrong original NAMECACHE C probe location")
    output = probe.parent.parent / direction
    cfg = output / CONFIG
    require(runtime.parent.as_posix() == "/tmp" and runtime.name.startswith(RUNTIME_PREFIX)
            and len(str(socket).encode()) < 108 and row["configuration"]["path"] == CONFIG
            and artifacts.observed(direction_ref(direction, row["configuration"])) == configuration(runtime).encode(),
            "wrong original private NAMECACHE configuration")
    blocks = row["blocks"]
    require(tuple(block["path"] for block in blocks) == (FIRST, REPLACEMENT)
            and len({block["sha256"] for block in blocks}) == len(blocks),
            "invalid original NAMECACHE block fixtures")
    for block in blocks:
        require(artifacts.observed(direction_ref(direction, block)), "empty original NAMECACHE block fixture")
    database = check_database(checks, database_file(runtime))
    pids = [command["pid"] for command in row["commands"]]
    uid = row["owned_uid"]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids), "invalid original NAMECACHE process identities")

    processes, official, epoch = [], {}, None
    for index, (command, actor) in enumerate(zip(row["commands"], actor_plan(direction), strict=True), start=1):
        serving = actor.mode is None
        configured = actor.role != "rust_client"
        options = (["-c", str(cfg), "-L", "ERROR"] if serving else
                   ["-c", str(cfg), "--"] if configured else [str(socket)])
        operation = () if serving else (actor.mode, *(str(output / block) for block in actor.blocks))
        argv = [participants[actor.role]["path"], *options, *operation]
        require(command["argv"] == argv and command.get("configuration") == (row["configuration"] if configured else None)
                and command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is (not serving) and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if serving else None)
                and not any(command.get(flag) for flag in UNCLEAN), "unclean or wrong NAMECACHE actor: " + actor.name)
        exit_check = checks[actor.name + ("-graceful-exit" if serving else "-exit")]["observation"]
        require(exit_check == {"actual": 0, "expected": 0}
                and all(type(code) is int for code in exit_check.values()), "wrong observed NAMECACHE exit: " + actor.name)
        if not serving:
            stdout = artifacts.observed(log_ref(direction, command, index, "stdout"))
            implementation = actor.role.partition("_")[0]
            require(stdout == expected_stdout(implementation, actor.mode),
                    "NAMECACHE client returned different bytes: " + actor.name)
            require(all(phase not in command for phase in CHECKPOINTS), "one-shot NAMECACHE caller claims live images")
            if actor.verifies_service:
                alive = checks[actor.name + "-original-service-alive"]["observation"]
                require(alive == {"pid": epoch} and type(alive["pid"]) is int,
                        "NAMECACHE operation observed the wrong service epoch: " + actor.name)
            continue
        epoch = command["pid"]
        listener = checks[actor.name + "-owns-listener"]["observation"]
        require(listener == {"pid": epoch, "uid": uid} and all(type(value) is int for value in listener.values()),
                "wrong NAMECACHE listener owner: " + actor.name)
        opened = checks[actor.name + "-opens-sqlite"]["observation"]
        require(opened == {**database, "owned_pid": epoch}
                and all(type(opened[key]) is int for key in ("inode", "owned_pid"))
                and all(type(num) is int for num in opened["device"]),
                "wrong NAMECACHE SQLite descriptor or service epoch: " + actor.name)
        ready, pre_stop = (command[phase] for phase in CHECKPOINTS)
        require(ready == pre_stop and ready["argv"] == argv, "NAMECACHE service image or arguments changed")
        binary, dependencies = check_images(artifacts, ready, participants[actor.role])
        official.update(check_libraries(ready["mapped_files"][1:], staged, actor.role))
        processes.append({"role": actor.name, "argv": argv, "binary": binary, "binary_before": binary["sha256"],
                          "binary_after": binary["sha256"], "loaded_files_before": dependencies,
                          "loaded_files_after": dependencies, "exit_code": command["exit_code"], "termination": "exited"})
    return processes, list(official.values())


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in DIRECTIONS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed NAMECACHE slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original NAMECACHE result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen NAMECACHE artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    staged, aliases = library_files(reference)
    processes, mapped = require_runtime(artifacts, report, row, direction, staged)
    require(receipt["processes"] == processes, "receipt differs from original NAMECACHE service observations")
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
        raise SystemExit(f"NAMECACHE evidence rejected: {error}")
