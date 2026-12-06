#!/usr/bin/env python3
"""Verify a direct IPv4 NAT-TEST challenge from the official C server."""

import argparse
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re

from arm_lifecycle_build import BuildRequirements, NativeTarget, validate_build
from nat_registration_evidence import c_build, rust_build
from nat_test_result import require_nat_test_result
from reference.daemon_compare.nat_observation import verify_libraries
from reference.daemon_compare.nat_test_contract import (
    CLIENT, CONFIG, NAT_CASES, NAT_EXIT_BLOCKER, PROFILE as RUN_PROFILE, REGISTRATION, RUN_KIND, SERVER,
    RUST_TARGETS as TARGET_SPECS, affected_c_source,
)
from reference.layout import UTIL_LIBRARY
from reference.build_targets import NAT_LIBRARY
from reference.linux_image_mappings import DIGEST, snapshot_mappings
from resolver_forward_hosts import absolute
from statistics_watch_initial import (
    Artifacts, GIT_BUILD, PUBLISHED_BUILD, REVISION, bounded, decode, require, sha,
)


ADAPTER = "nat-test-direct-linux"
BUILD_DIR = "nat-test-direct"
BUILD_KIND = f"local-{BUILD_DIR}-rust-build"
DIRECTION = "Rust-to-C"
PROTOCOLS = ("tcp", "udp")
CHECKPOINTS = ("ready_images", "pre_stop_images")
COMMANDS = {REGISTRATION: "rust_nat", SERVER: "c_service", CLIENT: "rust_client"}
RUST_TARGETS = {
    role: NativeTarget(program + "-cli" if role == "rust_client" else program, program,
                       str(PurePosixPath(manifest).parent), "src/main.rs")
    for role, (_, program, manifest) in TARGET_SPECS.items()
}


@dataclass(frozen=True)
class Selection:
    protocol: str

    def __post_init__(self):
        require(self.protocol in PROTOCOLS, "unknown direct NAT-TEST protocol")

    @property
    def profile(self):
        return f"nat-test-private-linux-ipv4-{self.protocol}"

    @property
    def case(self):
        return f"nat-test.direct-reachability:case:{self.protocol}"

    @property
    def name(self):
        return f"{DIRECTION}-{self.protocol}"

    @property
    def identity(self):
        return {"requirement": self.case, "profile": self.profile, "direction": DIRECTION, "adapter": ADAPTER}

    @classmethod
    def from_receipt(cls, receipt):
        selection = next((cls(protocol) for protocol in PROTOCOLS
                          if receipt["profile"] == cls(protocol).profile), None)
        require(selection is not None and all(receipt[key] == value for key, value in selection.identity.items())
                and type(receipt["schema"]) is int
                and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                     or receipt["schema"] == 2 and "published_reference" in receipt),
                "wrong reviewed NAT-TEST slot")
        return selection


def run_records(report, selection):
    actors, cases, network = (report[key] for key in ("participants", "cases", "network"))
    require(type(report["schema"]) is int and report["schema"] == 1 and report["kind"] == RUN_KIND
            and report["reference_profile"] == RUN_PROFILE and "failure" not in report
            and report["reference_build_kind"] in (GIT_BUILD, PUBLISHED_BUILD)
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"])
            and absolute(report["run_directory"])
            and actors.keys() == RUST_TARGETS.keys() | {"c_client", "c_service"}
            and all(ref.keys() == {"path", "sha256"} and absolute(ref["path"]) and DIGEST.fullmatch(ref["sha256"])
                    for ref in actors.values())
            and all(len({ref[key] for ref in actors.values()}) == len(actors) for key in ("path", "sha256"))
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and all(ref == {"path": RUST_TARGETS[role].program + ".cargo.jsonl", "sha256": ref["sha256"]}
                    and DIGEST.fullmatch(ref["sha256"]) for role, ref in report["rust_build"].items())
            and network.keys() == {"parent_netns", "netns"}
            and all(type(inode) is int and inode > 0 for inode in network.values())
            and network["netns"] != network["parent_netns"], "invalid original NAT-TEST comparison run")
    require(cases.keys() == NAT_CASES.keys(), "missing original direct NAT-TEST case")
    statuses = {case["status"] for case in cases.values()}
    require(statuses <= {"passed", "blocked", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "blocked" if "blocked" in statuses else "passed"),
            "wrong direct NAT-TEST run status")
    if report["status"] == "blocked":
        require(report["blockers"] == [NAT_EXIT_BLOCKER]
                and affected_c_source(report["reference_build_kind"], report["upstream"])
                and all(name.startswith("C-to-Rust-") and case["blocker"] == NAT_EXIT_BLOCKER
                        for name, case in cases.items() if case["status"] == "blocked"),
                "unverified NAT-TEST campaign upstream blocker")
    else:
        require("blockers" not in report, "unexpected NAT-TEST campaign blockers")

    row = cases[selection.name]
    require(row.get("status") == "passed" and not {"failure", "blocker"} & row.keys()
            and row["cleanup_errors"] == [] and tuple(command["name"] for command in row["commands"]) == tuple(COMMANDS)
            and (row["direction"], row["protocol"]) == NAT_CASES[selection.name]
            and row["configuration"]["path"] == CONFIG
            and all(isinstance(check, dict) and check["passed"] is True for check in row["checks"]),
            "selected NAT-TEST challenge or cleanup did not complete")
    return row


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def command_log(command, index, channel):
    expected = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == expected, "wrong original NAT-TEST command log")
    return {"path": expected, "sha256": command[channel + "_sha256"]}


def case_ref(selection, ref):
    name = ref["path"]
    require(PurePosixPath(name).name == name and name not in ("", ".", ".."), "invalid NAT-TEST artifact name")
    return {"path": f"{selection.name}/{name}", "sha256": ref["sha256"]}


def retained_records(artifacts, report, row, selection):
    references = [reference_record(report), *report["rust_build"].values(), case_ref(selection, row["configuration"])]
    for index, command in enumerate(row["commands"], 1):
        references.extend(case_ref(selection, command_log(command, index, channel)) for channel in ("stdout", "stderr"))
        for point in CHECKPOINTS:
            if command["name"] != CLIENT:
                references.extend(item["artifact"] for item in command[point]["mapped_files"])
            else:
                require(point not in command, "one-shot NAT-TEST client claims a live image")
    result = {}
    for original in references:
        ref = artifacts.run_ref(original)
        require(result.setdefault(ref["path"], ref["sha256"]) == ref["sha256"], "conflicting NAT-TEST artifacts")
    return result


def project(artifacts, receipt, report, row, selection, reference, rust):
    run_dir = artifacts.root / artifacts.run
    case_dir = run_dir / selection.name
    original = absolute(report["run_directory"]) / selection.name
    require(require_nat_test_result(case_dir, selection.name, row, row["checks"], report,
                                    original_directory=original) is False, "selected NAT-TEST case is blocked")
    artifacts.observed(case_ref(selection, row["configuration"]))

    refs, c_binaries, staged, generated, version = c_build(artifacts, receipt, report, reference, profile=RUN_PROFILE)
    official = {path: ref["sha256"] for path, ref in staged.items()}
    processes, libraries, uids = [], {}, set()
    checks = {check["name"]: check for check in row["checks"]}
    participants = report["participants"]
    for index, (command, (name, role)) in enumerate(zip(row["commands"], COMMANDS.items(), strict=True), 1):
        for channel in ("stdout", "stderr"):
            artifacts.observed(case_ref(selection, command_log(command, index, channel)))
        exit_check = name + ("-exit" if name == CLIENT else "-graceful-exit")
        require(checks[exit_check]["observation"] == {"actual": 0, "expected": 0},
                "nonzero original NAT-TEST exit observation")
        if name == CLIENT:
            continue

        uids.add(checks[f"{name}-owns-listener"]["observation"]["uid"])
        before, after = (command[point] for point in CHECKPOINTS)
        require(before == after and before["argv"] == command["argv"], "wrong original NAT-TEST daemon epoch")
        mappings = snapshot_mappings(before, participants[role])
        used = verify_libraries(mappings, role == "c_service", official)
        if role == "c_service":
            stems = {PurePosixPath(path).name.split(".so", 1)[0] for path in used}
            require({UTIL_LIBRARY[1], NAT_LIBRARY[1]} <= stems, "missing official NAT-TEST service libraries")
        libraries.update((path, staged[path]) for path in used)
        mapped = [artifacts.run_ref(ref) for _, ref in mappings]
        require(all(artifacts.by_path.get(ref["path"]) == ref["sha256"] for ref in mapped),
                "original NAT-TEST daemon image missing from artifacts")
        binary, *dependencies = mapped
        loaded = {ref["path"]: ref["sha256"] for ref in dependencies}
        processes.append({"role": name, "argv": command["argv"], "binary": binary,
                          "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                          "loaded_files_before": loaded, "loaded_files_after": loaded,
                          "exit_code": 0, "termination": "exited"})
    require(len(uids) == 1 and next(iter(uids)) > 0, "NAT-TEST daemons did not run under one unprivileged user")
    native, argv = rust_build(artifacts, receipt, report, reference, rust, COMMANDS[CLIENT],
                              targets=RUST_TARGETS, build_kind=BUILD_KIND, build_dir=BUILD_DIR)
    binaries = [participants[role] for role in COMMANDS.values()] + [c_binaries["c_service"]]
    return processes, BuildRequirements(selection.profile, (*refs, *native, *libraries.values()), tuple(binaries),
                                        rust["compiler"], argv, rust["host"], generated, version, None, None)


def verify(root, receipt):
    selection = Selection.from_receipt(receipt)
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original NAT-TEST run result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, selection)
    require(artifacts.by_path == retained_records(artifacts, report, row, selection), "wrong NAT-TEST artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, build = project(artifacts, receipt, report, row, selection, reference, rust)
    require(receipt["processes"] == processes, "receipt differs from original NAT-TEST daemon observations")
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
        raise SystemExit(f"NAT-TEST evidence rejected: {error}")
