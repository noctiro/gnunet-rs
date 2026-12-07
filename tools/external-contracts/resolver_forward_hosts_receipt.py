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
from reviewed_slot import ReviewedCatalog
from statistics_watch_initial import native_actor_argv, native_actor_path
from statistics_watch_receipt import (
    actor_from_run, check_elf, export, original_ref, published_version, reference_fields,
    regular_ref, run_ref, write_new,
)
from rust_build.artifacts import CargoArtifacts

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

CAPTURES = {capture.name: capture for capture in (resolver.HOSTS_CAPTURE, PTR_CAPTURE)}
RECEIPT_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError)


def reviewed_slots(source=None, capture=resolver.HOSTS_CAPTURE):
    catalog = ReviewedCatalog.load(source)
    scope = catalog.profiles[capture.profile]["implementation_inputs"]
    resolver.require(all(catalog.profiles[mode.profile]["implementation_inputs"] == scope for mode in CAPTURES.values()),
                     "shared Resolver builds require the same implementation inputs")
    return {direction: catalog.slot(profile.case, capture.profile, capture.adapter, direction)
            for direction, profile in capture.directions.items()}


@dataclass(frozen=True)
class ResolverRun:
    evidence_root: Path
    directory: Path
    capture: resolver.Capture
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
        return cls(root, directory, capture, observation, report, record, reference, directions)

    def receipt(self, rust_build, slot, provenance, inputs):
        root, capture = self.evidence_root, self.capture
        direction = slot.direction
        profile = capture.directions[direction]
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
        if not gate.local_result_enabled():
            resolver.verify_capture(root, receipt, capture)
        return receipt


def cargo_actor(messages, profile):
    return CargoArtifacts(messages).isolated_executable(
        "bin", profile.program, gate.ROOT / "apps" / profile.program / "Cargo.toml",
    )


def load_actor(root, profile, *, release_record=True):
    """Resolve the program from Cargo, with provenance checks for release captures."""
    root = root.resolve()
    log = gate.regular(root, f"{profile.direction}/cargo.jsonl")
    messages = resolver.bounded(log)
    binary = cargo_actor(messages, profile)
    resolver.require(binary == native_actor_path(root / "target", profile.program),
                     f"Resolver executable is outside the native Cargo output: {binary}")
    binary = gate.regular(root, binary.relative_to(root).as_posix())
    if release_record:
        receipt = gate.regular(root, f"{profile.direction}/build-result.json")
        record = resolver.decode(resolver.bounded(receipt))
        resolver.require(isinstance(record, dict) and record.get("kind") == resolver.BUILD_KIND
                         and type(record.get("schema")) is int and record["schema"] == resolver.BUILD_SCHEMA
                         and resolver.successful(record),
                         f"expected a successful Resolver build: {receipt}")
        resolver.require(record.get("cargo_log") == {"path": str(log), "sha256": resolver.sha(messages)},
                         f"Resolver Cargo log differs from the original build: {log}")
        resolver.require(record.get("binary") == regular_ref(binary),
                         f"Resolver executable differs from the original build: {binary}")
    return binary


def record_build(output, direction, *, release_record=True):
    resolver.require(platform.system() == "Linux", "the Resolver build requires a Linux host")
    profile = resolver.HOSTS_CAPTURE.directions[direction]
    if release_record:
        slot = reviewed_slots()[direction]
        revision, inputs = source_revision(), slot.implementation_inputs()
    build_root = output.resolve()
    directory = build_root / direction
    directory.mkdir(parents=True, exist_ok=False)
    compiler, cargo, stderr = (directory / name for name in ("rustc-info.txt", "cargo.jsonl", "cargo.stderr"))
    env = {key: value for key, value in os.environ.items()
           if key not in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"}}
    rustc = shutil.which("rustc")
    resolver.require(rustc is not None, "the installed Rust compiler was not found")
    env.update(RUSTC=rustc, RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="", CARGO_INCREMENTAL="0")
    info = subprocess.run([rustc, "-vV"], cwd=gate.ROOT, env=env, capture_output=True, check=True, timeout=15)
    resolver.compiler_host(info.stdout)
    args = native_actor_argv(profile.package, profile.program, build_root / "target")
    with cargo.open("xb") as stdout, stderr.open("xb") as errors:
        subprocess.run(args, cwd=gate.ROOT, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=errors, check=True)
    binary = load_actor(build_root, profile, release_record=False)
    check_elf(binary)
    if not release_record:
        return binary
    compiler.write_bytes(info.stdout)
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
    slots = reviewed_slots(source, capture)
    slot = next(iter(slots.values()))
    implementation = slot.implementation_inputs()
    tracked = slot.pinned_inputs(source)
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
            seen.add(key)
            receipts.append((receipt, selected))
    resolver.require(receipts and slot.implementation_inputs() == implementation
                     and slot.pinned_inputs(source) == tracked,
                     "missing capture or sources changed during receipt assembly")
    return export(root, output, receipts, record_prefix="resolver-" + capture.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("build-rust")
    build.add_argument("direction", nargs="?", choices=resolver.PROFILES, help="build both directions if omitted")
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--live-only", action="store_true", help="build comparison actors without a release record")
    assembly = modes.add_parser("assemble")
    for name in ("evidence-root", "rust-build", "output"):
        assembly.add_argument("--" + name, type=Path, required=True)
    assembly.add_argument("--reference-source", type=Path, help="pinned checkout for any Git reference capture")
    assembly.add_argument("--profile", choices=CAPTURES, default=resolver.RUN_PROFILE)
    assembly.add_argument("--run", type=Path, action="append", required=True)
    args = parser.parse_args()
    if args.mode == "build-rust":
        failed = False
        for direction in (args.direction,) if args.direction else resolver.PROFILES:
            try:
                print(record_build(args.output, direction, release_record=not args.live_only))
            except RECEIPT_ERRORS as error:
                print(f"Resolver {direction} build: {error}", file=sys.stderr)
                failed = True
        return int(failed)
    print(assemble(args.evidence_root, args.reference_source, args.output, args.rust_build, args.run,
                   CAPTURES[args.profile]))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RECEIPT_ERRORS as error:
        raise SystemExit(f"Resolver receipt refused: {error}")
