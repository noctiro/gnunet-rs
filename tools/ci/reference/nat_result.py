"""Verify a retained NAT manual registration candidate without running its actors."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reference.build_reference import BUILD_ORIGINS, REVISION, TAG
from reference.build_targets import OPTIONAL_ACTORS
from reference.daemon_compare.nat_contract import DIRECTIONS, FIXTURES, PROFILE, RUST_TARGETS, case_directory
from reference.daemon_compare.nat_observation import (
    absolute, hex_value, require, require_direction, run_header, run_participants, verify_libraries,
)
from reference.policy import published_target
from rust_build.artifacts import CargoArtifacts, MAX_CARGO_LOG
from campaign_artifacts import retained_bytes
from retained_linux_images import RetainedLinuxImages


def reference_inputs(output, report, participants, origin):
    raw = retained_bytes(output, "reference-build.json", report["reference_receipt_sha256"],
                         8 * 1024 * 1024, "NAT reference build")
    manifest = json.loads(raw)
    upstream = manifest["upstream"]
    require(manifest["kind"] == report["reference_build_kind"] and manifest["status"] == "passed"
            and manifest["source_unchanged"] is True and upstream == report["upstream"],
            "reference build does not match the comparison")
    if origin == "pinned":
        require(upstream.get("revision") == REVISION and upstream.get("tag") == TAG
                and upstream.get("tracked_sources_clean") is True and hex_value(upstream.get("tracked_input_sha256")),
                "wrong pinned C source")
    else:
        require(all(upstream.get(key) == value for key, value in published_target().identity().items())
                and hex_value(upstream.get("source_tree_sha256")), "wrong signed C release source")

    prefix, build = absolute(manifest["prefix"]), absolute(manifest["build"])
    actors = OPTIONAL_ACTORS[PROFILE].executables
    build_actors = manifest[PROFILE]["artifacts"]
    require(build_actors.keys() == actors.keys(), "unexpected C build roles")
    for role, target in actors.items():
        record = build_actors[role]
        staged, original = absolute(record["path"]), absolute(record["built_path"])
        require(original == build / target.build_path and staged == prefix / target.install_dir / original.name
                and participants["c_" + role] == {"path": str(staged), "sha256": record["sha256"]},
                "C actor does not match the official build: " + role)

    libraries = {}
    for record in [*manifest["libraries"], *manifest[PROFILE]["libraries"]]:
        path, digest = absolute(record["path"]), record["sha256"]
        require(path.parent == prefix / "lib" and hex_value(digest)
                and libraries.setdefault(str(path), digest) == digest, "wrong staged reference library")
    return libraries


def build_inputs(output, report, origin):
    participants = run_participants(report)
    workspace = absolute(report["workspace"])
    logs = report["rust_build"]
    require(logs.keys() == RUST_TARGETS.keys(), "missing isolated Rust build logs")
    for role, (kind, name, manifest) in RUST_TARGETS.items():
        ref = logs[role]
        require(ref["path"] == f"{name}.cargo.jsonl", "incorrect retained build log for " + role)
        raw = retained_bytes(output, ref["path"], ref["sha256"], MAX_CARGO_LOG, "NAT Cargo log")
        original = CargoArtifacts(raw).reported_isolated_executable(kind, name, workspace / manifest)
        require(str(original) == participants[role]["path"], "Rust actor does not match Cargo: " + role)
    return participants, reference_inputs(output, report, participants, origin)


def verify(output, report, origin, *, profile=PROFILE, require_images=True):
    try:
        unrelocated = run_header(report, BUILD_ORIGINS[origin], profile=profile)
        participants, libraries = build_inputs(output, report, origin)
        images = RetainedLinuxImages(output) if require_images else None
        for direction in DIRECTIONS:
            directory = case_directory(direction, profile=profile)
            folder = output / directory

            def read(ref, limit):
                return retained_bytes(folder, ref["path"], ref["sha256"], limit, "NAT case")

            observed = require_direction(read, report["directions"][direction], direction,
                                         participants, unrelocated / directory, profile=profile, require_images=require_images)
            for _, role, before, mappings in observed:
                images.require_snapshot(before, participants[role])
                verify_libraries(mappings, role.startswith("c_"), libraries)
        require(len({row["owned_runtime"] for row in report["directions"].values()}) == len(DIRECTIONS),
                "comparison directions reused a runtime")
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError(f"NAT registration: malformed artifact ({error})") from error


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="retained comparison directory")
    parser.add_argument("--origin", choices=BUILD_ORIGINS, required=True)
    parser.add_argument("--comparison-profile", choices=FIXTURES, default=PROFILE)
    args = parser.parse_args()
    try:
        with (args.output / "result.json").open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "report exceeded the size bound")
        verify(args.output, json.loads(raw), args.origin, profile=args.comparison_profile)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("NAT manual registration candidate: verified retained run artifacts (release review pending)")
