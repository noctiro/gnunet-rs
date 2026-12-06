#!/usr/bin/env python3
"""Verify public GNS publication and exact lookup across direct IPv4 DHT peers."""

import argparse
import configparser
from pathlib import Path, PurePosixPath
import re

from arm_lifecycle_build import BuildRequirements, WATCH_PROFILES, validate_build, watch_build_refs
from gns_local_evidence import C_TARGETS, c_build_libraries, c_build_requirements, check_libraries, rust_build_requirements
from gns_peer_result import MAX_COMMANDS, require_gns_peer_result
from reference.daemon_compare import gns_local_contract as local, gns_peer_contract as peer
from reference.linux_image_mappings import snapshot_mappings
from resolver_forward_hosts import absolute, check_images
from retained_linux_images import RetainedLinuxImages
from statistics_watch_initial import Artifacts, REVISION, bounded, decode, require, sha


PROFILE = "gns-private-ipv4-direct-dht"
CASE = "gns.direct-ipv4-public-record-lookup:case:1"
ADAPTER = "gns-direct-ipv4-dht-linux"
WATCH = WATCH_PROFILES["C-to-Rust"]
RUST_BUILD = "rust-native-build.json"
COMPILER = "rustc-info.txt"


def require_slot(receipt):
    require("peer-" + receipt["direction"] in peer.GNS_PEER_CASES
            and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong GNS peer slot")


def read_capture(artifacts, observation, direction):
    case = "peer-" + direction
    require(case in peer.GNS_PEER_CASES and PurePosixPath(observation["path"]).name == "result.json", "wrong GNS peer result")
    report = decode(artifacts.read(observation))
    rows, network = report["directions"], report["network"]
    require(type(report["schema"]) is int and report["schema"] == 1 and report["kind"] == peer.RUN_KIND
            and report["reference_profile"] == local.REFERENCE_PROFILE and "failure" not in report
            and "blockers" not in report and case in rows and rows.keys() <= peer.GNS_PEER_CASES.keys() | local.DIRECTIONS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"])
            and network.keys() == {"parent_netns", "netns"}
            and all(type(value) is int and value > 0 for value in network.values())
            and network["parent_netns"] != network["netns"], "wrong original private GNS peer campaign")
    row = rows[case]
    statuses = {sibling["status"] for sibling in rows.values()}
    require(row["status"] == "passed" and statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["cleanup_errors"] == [] and "failure" not in row and "blocker" not in row,
            "selected GNS peer row or runtime cleanup failed")
    checks = row["checks"]
    require(all(check["passed"] is True for check in checks)
            and peer.GNS_PEER_CHECKS <= {check["name"] for check in checks}, "missing GNS peer observations")
    runtime = absolute(row["runtime_root"])
    require(runtime.parent == PurePosixPath("/tmp") and runtime.name.startswith("gn-gnsp-"),
            "wrong original GNS peer runtime")
    participants = report["participants"]
    require(participants.keys() == C_TARGETS.keys() | local.RUST_TARGETS.keys()
            and all(set(actor) == {"path", "sha256"} and absolute(actor["path"])
                    and re.fullmatch(r"[0-9a-f]{64}", actor["sha256"]) is not None
                    for actor in participants.values())
            and report["rust_build"].keys() == local.RUST_LOG_TARGETS.keys(), "wrong original GNS peer participant set")
    return report, row, case


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def snapshots(command):
    if command["one_shot"] is True:
        for phase in ("executed", "exiting"):
            yield command["exec_trace"]["images"][phase], phase == "exiting"
    else:
        for phase in peer.IMAGE_PHASES:
            yield command[phase], True


def retained_records(artifacts, report, row, case):
    records = {}

    def add(ref):
        path = PurePosixPath(ref["path"])
        require(path.parts and not path.is_absolute() and ".." not in path.parts and path.as_posix() == ref["path"]
                and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is not None, "invalid original GNS peer artifact")
        resolved = artifacts.run_ref(ref)
        require(records.setdefault(resolved["path"], resolved["sha256"]) == resolved["sha256"],
                "conflicting original GNS peer artifacts")

    def local_ref(ref):
        add({"path": f"{case}/{ref['path']}", "sha256": ref["sha256"]})

    add(reference_record(report))
    for role, (_, program, _) in local.RUST_LOG_TARGETS.items():
        log = report["rust_build"][role]
        require(log["path"] == f"{program}.cargo.jsonl", "wrong original GNS peer Cargo log")
        add(log)
    for key, name in (("rust_native_build", RUST_BUILD), ("rust_compiler", COMPILER),
                      ("statistics_watch_build", local.STATISTICS_WATCH_BUILD)):
        require(report[key]["path"] == name, "wrong retained GNS peer build path")
        add(report[key])
    local_ref(row["peer_witness"])
    participants = {actor["path"]: actor for actor in report["participants"].values()}
    commands = row["commands"]
    require(isinstance(commands, list) and 0 < len(commands) <= MAX_COMMANDS, "excessive GNS peer command list")
    for command in commands:
        local_ref(command["configuration"])
        for channel in ("stdout", "stderr"):
            local_ref({"path": command[channel], "sha256": command[channel + "_sha256"]})
        if "stdin" in command:
            local_ref(command["stdin"])
        actor = participants[command["argv"][0]]
        for image, _ in snapshots(command):
            for _, ref in snapshot_mappings(image, actor):
                add(ref)
    return records


def require_runtime(artifacts, report, row, case, reference):
    directory = artifacts.root / artifacts.run
    participants = report["participants"]
    original = {actor["path"]: (name, actor) for name, actor in participants.items()}
    require(len(original) == len(participants) == len({actor["sha256"] for actor in participants.values()}),
            "aliased GNS peer participants")
    require_gns_peer_result(directory / case, case, row, row["checks"], participants,
                            images=RetainedLinuxImages(directory))
    staged = c_build_libraries(reference)
    processes, used, mapped, setup = [], set(), {}, []
    config_name = local.CONFIGURATIONS["service"]
    configs = {config_name, local.CONFIGURATIONS["arm"], peer.DHT_CLIENT_CONFIG, peer.PUBLIC_RESOLVER_CONFIG}
    source = row["publisher"]
    for command in row["commands"]:
        actor, participant = original[command["argv"][0]]
        used.add(actor)
        role = command["name"]
        argv = command["argv"]
        configuration = command["configuration"]
        side = actor.partition("_")[0]
        path = absolute(argv[2])
        require(path.name in configs and path.parts[-3:] == (case, side, path.name)
                and configuration["path"] == f"{side}/{path.name}"
                and argv[1:5] == ["-c", str(path), "-L", "ERROR"], "unbound original GNS peer configuration: " + role)
        if role == f"{side}-statistics":
            raw = artifacts.observed({**configuration, "path": f"{case}/{configuration['path']}"})
            values = configparser.ConfigParser(interpolation=None)
            try:
                values.read_string(raw.decode("utf-8"))
            except configparser.Error as error:
                raise ValueError("invalid original GNS peer service configuration") from error
            require(path.name == config_name and values["PATHS"]["GNUNET_USER_RUNTIME_DIR"] == f"{row['runtime_root']}/{side}",
                    "GNS peer service configuration points outside its owned runtime")
        daemon = command["one_shot"] is False
        status = 3 if role == "peer-isolated" else 0
        require(type(command["exit_code"]) is int and command["exit_code"] == status
                and command["diagnostic"] is False and command["owned_process_group"] is True
                and not any(key in command for key in ("launch_failure", "interrupted", "forced_kill",
                                                       "forced_cleanup", "deferred_signals"))
                and (command.get("stop_signal") == "SIGTERM" if daemon else command["timed_out"] is False),
                "unclean original GNS peer process: " + role)
        if role == "peer-create-zone":
            require(actor == f"{source}_identity_cli" and path.name == config_name
                    and argv[5:] == ["-C", local.ZONE], "wrong original GNS peer zone creation")
            setup.append(role)
        if role == "peer-get-zone":
            setup.append(role)
        if "stdin" in command:
            ref = command["stdin"]
            require(role == "peer-import" and actor == f"{source}_namestore_cli"
                    and path.name == config_name and argv[5:] == ["--from-stdin", "--batch-size", "1"]
                    and ref["path"] == peer.IMPORT_FILENAME
                    and artifacts.observed({**ref, "path": f"{case}/{ref['path']}"}) == peer.import_bytes(),
                    "wrong original public/private GNS import")
            setup.append(role)
        for image, completed in snapshots(command):
            mapped.update(check_libraries(image["mapped_files"][1:], staged, actor, require_loaded=completed))
        if daemon:
            binary, files = check_images(artifacts, command[peer.IMAGE_PHASES[0]], participant)
            processes.append({"role": role, "argv": command["argv"], "binary": binary,
                              "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                              "loaded_files_before": files, "loaded_files_after": files,
                              "exit_code": 0, "termination": "exited"})
    require(setup == ["peer-create-zone", "peer-get-zone", "peer-import"], "wrong original GNS peer publication setup")
    return processes, list(mapped.values()), used


def build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, used, rust_record):
    refs, c_refs, generated, version = c_build_requirements(artifacts, receipt, report, reference)
    workspace, rust_refs = rust_build_requirements(artifacts, receipt, report, reference, rust)
    watch_record, watch_build = watch
    for original, key in ((rust_record, "rust_native_build"), (rust["compiler"], "rust_compiler"),
                          (watch_record, "statistics_watch_build")):
        copied = report[key]
        require(original["sha256"] == copied["sha256"], "retained GNS peer build copy differs: " + key)
        artifacts.observed(copied)
    refs.extend((*rust_refs, *mapped, *watch_build_refs(receipt, report, rust, watch, workspace,
                                                      "rust_statistics", WATCH)))
    active = sorted(used | {"rust_helper"})
    binaries = [report["participants"][actor] for actor in active]
    binaries.extend(c_refs[actor] for actor in active if actor in c_refs)
    return BuildRequirements(PROFILE, tuple(refs), tuple(binaries), rust["compiler"], rust["actors"]["rust_dht"]["argv"],
                             rust["host"], generated, version, watch_record, WATCH)


def statistics_record(receipt):
    records = [ref for ref in receipt["build"]["inputs"]
               if PurePosixPath(ref["path"]).parts[-2:] == (WATCH.direction, "build-result.json")]
    require(len(records) == 1, "expected the original C-to-Rust STATISTICS service build")
    return records[0]


def verify(root, receipt):
    require_slot(receipt)
    artifacts = Artifacts(root, receipt)
    report, row, case = read_capture(artifacts, receipt["observation"], receipt["direction"])
    require(artifacts.by_path == retained_records(artifacts, report, row, case), "wrong GNS peer raw artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust_record = receipt["build"]["receipt"]
    rust = decode(artifacts.read(rust_record))
    watch_record = statistics_record(receipt)
    watch = watch_record, decode(artifacts.read(watch_record))
    processes, mapped, used = require_runtime(artifacts, report, row, case, reference)
    require(receipt["processes"] == processes, "GNS peer receipt differs from original daemon lifecycles")
    validate_build(artifacts, receipt, build_requirements(artifacts, receipt, report, reference, rust, watch,
                                                        mapped, used, rust_record))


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
        raise SystemExit(f"GNS peer evidence rejected: {error}")
