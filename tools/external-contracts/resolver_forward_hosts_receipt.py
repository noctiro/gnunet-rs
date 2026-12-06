#!/usr/bin/env python3
"""Build native RESOLVER participants and export reviewed lookup receipts."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

import release as gate
import resolver_forward_hosts as resolver
from resolver_reverse_ptr_evidence import PTR_CAPTURE
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import (
    actor_from_run, check_elf, export, original_ref, published_version, reference_fields,
    regular_ref, run_ref, write_new,
)
from rust_build.artifacts import CargoArtifacts

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

CAPTURES = {capture.name: capture for capture in (resolver.HOSTS_CAPTURE, PTR_CAPTURE)}


@dataclass(frozen=True)
class ReviewedResolver(ReviewedSlot):
    selected: resolver.Profile
    capture: resolver.Capture

    @classmethod
    def load(cls, source=None, capture=resolver.HOSTS_CAPTURE):
        requirements, survey, _, lock = gate.read_requirements()
        catalog = gate.reviewed_additions(requirements, survey, gate.semantic_summaries(requirements, survey),
                                          gate.DATA, source)
        resolver.require(catalog is not None, "Resolver needs a pinned release review")
        cases = gate.indexed(catalog["cases"], "reviewed case")
        profiles = gate.indexed(catalog["profiles"], "reviewed profile")
        profile = profiles[capture.profile]
        resolver.require(all(profiles[mode.profile]["implementation_inputs"] == profile["implementation_inputs"]
                             for mode in CAPTURES.values()), "shared Resolver builds require the same implementation inputs")
        adapter = gate.indexed(catalog["adapters"], "reviewed adapter")[capture.adapter]
        return {direction: cls(cases[selected.case], profile, adapter, direction, survey["paths"],
                               lock["requirements_sha256"], catalog["published_reference"], selected, capture)
                for direction, selected in capture.directions.items()}


@dataclass(frozen=True)
class ResolverRun:
    evidence_root: Path
    directory: Path
    observation: dict
    report: dict
    reference_record: dict
    reference: dict
    directions: tuple[str, ...]

    @classmethod
    def load(cls, root, path, capture):
        observation = regular_ref(path, root)
        report = resolver.decode(gate.pinned_bytes(root, observation)[1])
        directions = resolver.capture_directions(report, capture)
        directory = root / Path(observation["path"]).parent
        record = run_ref(root, directory, {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]})
        reference = resolver.decode(gate.pinned_bytes(root, record)[1])
        return cls(root, directory, observation, report, record, reference, directions)

    def receipt(self, rust_build, slot, provenance, inputs):
        root, profile = self.evidence_root, slot.selected
        direction = profile.direction
        capture = slot.capture
        row = self.report["directions"][direction]["profiles"][capture.name]
        processes, files = observed_processes(root, self.directory / direction / capture.name, row)
        files.append(self.reference_record)
        files.extend(run_ref(root, self.directory, self.report[key]["artifact"])
                     for key in ("hosts", *capture.extra_fixtures))
        artifacts = {}
        for item in files:
            resolver.require(artifacts.setdefault(item["path"], item) == item, "conflicting observed artifact digest")
        receipt = {
            **provenance, "kind": "external-boundary-receipt", "requirement": profile.case,
            "profile": capture.profile, "direction": direction, "adapter": capture.adapter,
            "result": "pass", "implementation_inputs": inputs,
            "build": build_provenance(root, rust_build, self.reference, profile, capture),
            "processes": processes, "artifacts": list(artifacts.values()), "observation": self.observation,
        }
        resolver.verify_capture(root, receipt, capture)
        return receipt


def record_build(output, direction):
    resolver.require(platform.system() == "Linux", "the Resolver build requires a Linux host")
    slot = ReviewedResolver.load()[direction]
    profile = slot.selected
    revision, inputs = source_revision(), slot.implementation_inputs()
    directory = output.resolve() / direction
    directory.mkdir(parents=True, exist_ok=False)
    compiler, cargo, stderr = (directory / name for name in ("rustc-info.txt", "cargo.jsonl", "cargo.stderr"))
    env = {key: value for key, value in os.environ.items()
           if key not in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"}}
    rustc = shutil.which("rustc")
    resolver.require(rustc is not None, "the installed Rust compiler was not found")
    env.update(RUSTC=rustc, RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="", CARGO_INCREMENTAL="0")
    info = subprocess.run([rustc, "-vV"], cwd=gate.ROOT, env=env, capture_output=True, check=True, timeout=15)
    target = resolver.compiler_host(info.stdout)
    compiler.write_bytes(info.stdout)
    args = ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", profile.package,
            "--bin", profile.program, "--target", target, "--target-dir", str(directory / "target"),
            "--message-format=json"]
    with cargo.open("xb") as stdout, stderr.open("xb") as errors:
        subprocess.run(args, cwd=gate.ROOT, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=errors, check=True)
    binary = CargoArtifacts(resolver.bounded(cargo)).isolated_executable(
        "bin", profile.program, gate.ROOT / "apps" / profile.program / "Cargo.toml",
    )
    check_elf(binary)
    lock = regular_ref(gate.ROOT / "Cargo.lock")
    resolver.require(lock["sha256"] == inputs["Cargo.lock"] and source_revision() == revision
                     and slot.implementation_inputs() == inputs, "sources changed during the native build")
    write_new(directory / "build-result.json", {
        "schema": resolver.BUILD_SCHEMA, "kind": resolver.BUILD_KIND, "exit_code": 0,
        "host": {"system": platform.system(), "machine": platform.machine()},
        "argv": args, "source_revision": revision, "source_inputs": inputs, "binary": regular_ref(binary),
        "compiler": regular_ref(compiler), "cargo_log": regular_ref(cargo), "cargo_stderr": regular_ref(stderr),
        "lockfile": lock,
    })
    return binary


def build_provenance(root, rust_record, reference, profile, capture):
    rust = resolver.decode(gate.pinned_bytes(root, rust_record)[1])
    c_binary = reference["resolver"]["artifacts"][profile.c_artifact]
    binaries = [original_ref(root, ref) for ref in (
        rust["binary"], c_binary, {"path": c_binary["built_path"], "sha256": c_binary["sha256"]},
    )]
    for binary in binaries:
        check_elf(gate.regular(root, binary["path"]))
    compiler = original_ref(root, rust["compiler"])
    inputs = [compiler, *(original_ref(root, ref) for ref in (
        rust["cargo_log"], rust["cargo_stderr"], reference["generated_config"],
        *reference["resolver"]["generated_configurations"],
        *({"path": row["log"], "sha256": row["log_sha256"]}
          for row in reference["commands"] + reference["tool_versions"]),
    ))]
    return {"profile": capture.profile, "argv": rust["argv"], "toolchain": {"rustc": compiler, "host": rust["host"]},
            "binaries": binaries, "inputs": inputs, "receipt": rust_record}


def observed_processes(root, run_root, row):
    commands = row["commands"]
    originals = {query["command"]: query["original_connection"] for query in row["queries"]}
    processes, files = [], []
    for command in commands:
        if command["name"] in originals:
            connection = originals[command["name"]]
            command = {**command, "ready_images": connection["images_before"],
                       "pre_stop_images": connection["images_after"]}
        actor, logs = actor_from_run(root, run_root, command)
        processes.append(actor)
        files.extend(logs)
        for phase in ("ready_images", "pre_stop_images"):
            files.extend(run_ref(root, run_root, item["artifact"]) for item in command[phase]["mapped_files"])
    files.append(run_ref(root, run_root, row["configuration"]))
    return processes, files


def assemble(root, source, output, build, observations, capture=resolver.HOSTS_CAPTURE):
    root = root.resolve()
    slots = ReviewedResolver.load(source, capture)
    slot = next(iter(slots.values()))
    implementation = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    builds, receipts, seen = {}, [], set()
    for path in observations:
        run = ResolverRun.load(root, path, capture)
        provenance = reference_fields(root, run.reference, source, slots[run.directions[0]], tracked)
        for direction in run.directions:
            if direction not in builds:
                builds[direction] = regular_ref(build / direction / "build-result.json", root)
            selected = slots[direction]
            receipt = run.receipt(builds[direction], selected, provenance, implementation)
            key = direction, published_version(receipt)
            resolver.require(key not in seen, "duplicate Resolver direction and reference source")
            selected.binding(key[1])
            seen.add(key)
            receipts.append((receipt, selected))
    resolver.require(receipts and slot.implementation_inputs() == implementation
                     and (source is None or gate.tracked_inputs(source) == tracked),
                     "missing capture or sources changed during receipt assembly")
    return export(root, output, receipts, record_prefix="resolver-" + capture.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("build-rust")
    build.add_argument("direction", choices=resolver.PROFILES)
    build.add_argument("--output", type=Path, required=True)
    assembly = modes.add_parser("assemble")
    for name in ("evidence-root", "rust-build", "output"):
        assembly.add_argument("--" + name, type=Path, required=True)
    assembly.add_argument("--reference-source", type=Path, help="pinned checkout for any Git reference capture")
    assembly.add_argument("--profile", choices=CAPTURES, default=resolver.RUN_PROFILE)
    assembly.add_argument("--run", type=Path, action="append", required=True)
    args = parser.parse_args()
    if args.mode == "build-rust":
        print(record_build(args.output, args.direction))
    else:
        print(assemble(args.evidence_root, args.reference_source, args.output, args.rust_build, args.run,
                       CAPTURES[args.profile]))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, gate.Invalid, subprocess.SubprocessError) as error:
        raise SystemExit(f"Resolver receipt refused: {error}")
