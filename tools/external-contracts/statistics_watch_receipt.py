#!/usr/bin/env python3
"""Build the native Rust STATISTICS actor or export reviewed WATCH evidence."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

import release as gate
import statistics_watch_initial as watch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rust_build.artifacts import CargoArtifacts
from reference import published_source


@dataclass(frozen=True)
class ReviewedWatch:
    watch_profile: watch.WatchProfile
    case: dict
    profile: dict
    adapter: dict
    reference_inputs: dict
    requirements_sha256: str
    published_reference: dict | None

    @classmethod
    def load(cls, direction, source=None):
        return cls.load_slots((direction,), source)[direction]

    @classmethod
    def load_slots(cls, directions, source=None):
        requirements, survey, _, lock = gate.read_requirements()
        drafts = gate.semantic_summaries(requirements, survey)
        catalog = gate.reviewed_additions(requirements, survey, drafts, gate.DATA, source)
        watch.require(catalog is not None, "the WATCH case needs a pinned release review")
        cases = gate.indexed(catalog["cases"], "reviewed case")
        profiles = gate.indexed(catalog["profiles"], "reviewed profile")
        adapter = gate.indexed(catalog["adapters"], "reviewed adapter")[watch.ADAPTER]
        slots = {}
        for direction in directions:
            selected = watch.PROFILES[direction]
            case, profile = cases[selected.case], profiles[selected.profile]
            slot = cls(selected, case, profile, adapter, survey["paths"], lock["requirements_sha256"],
                       catalog.get("published_reference"))
            watch.require(any(all(row[key] == value for key, value in slot.selection().items())
                              for row in case["evidence_slots"]), "the selected WATCH topology is not reviewed")
            slots[direction] = slot
        return slots

    def implementation_inputs(self):
        return gate.implementation_inputs(gate.ROOT, self.profile["implementation_inputs"])

    def selection(self):
        return {"profile": self.watch_profile.profile, "direction": self.watch_profile.direction,
                "adapter": watch.ADAPTER}

    def binding(self, published_release=None):
        selection = self.selection()
        origin = None
        if published_release is not None:
            origin = self.published_reference
            watch.require(origin is not None and published_release == origin["version"],
                          "the WATCH signed package is not reviewed")
            selection["published_release"] = published_release
        watch.require(selection in self.case["evidence_slots"], "the selected WATCH evidence slot is not reviewed")
        return gate.evidence_review(self.case, self.profile, self.watch_profile.direction, self.adapter, origin)


@dataclass(frozen=True)
class Capture:
    direction: str
    run: Path
    rust_build: Path


def write_new(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def regular_ref(path, root=None):
    path = Path(path).absolute()
    if root is None:
        return {"path": str(path), "sha256": gate.sha(path)}
    base = root if path.is_relative_to(root) else root.resolve()
    name = path.relative_to(base).as_posix()
    bound = gate.regular(root, name)
    return {"path": name, "sha256": gate.sha(bound)}


def check_elf(path):
    with Path(path).open("rb") as stream:
        watch.require(stream.read(4) == b"\x7fELF", "WATCH actors require native Linux executable files")


def record_build(output, direction):
    watch.require(platform.system() == "Linux", "the WATCH build requires a Linux host")
    slot = ReviewedWatch.load(direction)
    profile = slot.watch_profile
    source = slot.implementation_inputs()
    build_root = output.resolve()
    output = build_root / direction
    output.mkdir(parents=True, exist_ok=False)
    toolchain = output / "rustc-info.txt"
    cargo_log = output / "cargo.jsonl"
    cargo_stderr = output / "cargo.stderr"
    env = dict(os.environ)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(key, None)
    rustc = shutil.which("rustc")
    watch.require(rustc is not None, "the installed Rust compiler was not found")
    env.update(RUSTC=rustc, RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")
    info = subprocess.run([rustc, "-vV"], cwd=gate.ROOT, env=env, capture_output=True, check=True, timeout=15)
    target = watch.compiler_host(info.stdout)
    toolchain.write_bytes(info.stdout)
    target_dir = build_root / "target"
    cargo_argv = ["cargo", "build", "--locked", "--offline", "--jobs", "1",
                  "--package", profile.package, "--bin", profile.program,
                  "--target", target, "--target-dir", str(target_dir), "--message-format=json"]
    if profile.feature:
        cargo_argv.extend(("--no-default-features", "--features", profile.feature))
    with cargo_log.open("wb") as stdout, cargo_stderr.open("wb") as stderr:
        subprocess.run(cargo_argv, cwd=gate.ROOT, env=env, stdin=subprocess.DEVNULL,
                       stdout=stdout, stderr=stderr, check=True)
    binary = CargoArtifacts(cargo_log.read_bytes()).binary(
        profile.program, gate.ROOT / "apps" / profile.package / "Cargo.toml")
    check_elf(binary)
    watch.require(source == slot.implementation_inputs(), "source changed during the Rust build")
    result = {"schema": watch.BUILD_SCHEMA, "kind": watch.BUILD_KIND, "exit_code": 0,
              "host": {"system": platform.system(), "machine": platform.machine()},
              "argv": cargo_argv, "source_inputs": source, "binary": regular_ref(binary),
              "cargo_log": regular_ref(cargo_log), "cargo_stderr": regular_ref(cargo_stderr),
              "compiler": regular_ref(toolchain),
              "lockfile": regular_ref(gate.ROOT / "Cargo.lock")}
    write_new(output / "build-result.json", result)
    return binary


def original_ref(root, ref):
    actual = regular_ref(ref["path"], root)
    watch.require(actual["sha256"] == ref["sha256"], "build artifact changed: " + ref["path"])
    return actual


def run_ref(root, run_root, ref):
    name = gate.relative(ref["path"])
    return {"path": (run_root.relative_to(root) / name).as_posix(), "sha256": ref["sha256"]}


def actor_from_run(root, run_root, row):
    def observation(phase):
        epoch = row[phase]
        watch.require("binary" in epoch and "loaded_files" in epoch, "missing live actor images")
        binary = run_ref(root, run_root, epoch["binary"])
        loaded = {}
        for path, digest in epoch["loaded_files"].items():
            item = run_ref(root, run_root, {"path": path, "sha256": digest})
            loaded[item["path"]] = item["sha256"]
        return binary, loaded

    before, loaded_before = observation("ready_images")
    after, loaded_after = observation("pre_stop_images")
    watch.require(before == after, "actor executable changed between live captures")
    watch.require(type(row["exit_code"]) is int and row["exit_code"] == 0
                  and not any(row.get(key) for key in ("forced_kill", "forced_cleanup", "timed_out", "launch_failure")),
                  "actor lacks a normal exit")
    logs = [run_ref(root, run_root, {"path": row[key], "sha256": row[key + "_sha256"]})
            for key in ("stdout", "stderr")]
    return {
        "role": row["name"], "argv": row["argv"], "binary": before,
        "binary_before": before["sha256"], "binary_after": after["sha256"],
        "exit_code": row["exit_code"], "termination": "exited",
        "loaded_files_before": loaded_before, "loaded_files_after": loaded_after,
    }, logs


def reference_fields(root, c, source, slot, reference):
    if c["kind"] == watch.GIT_BUILD:
        watch.require(source is not None and Path(c["source"]).resolve() == source.resolve()
                      and reference == slot.reference_inputs, "official source checkout does not match the locked survey")
        slot.binding()
        return {"schema": 1, "reference_revision": gate.REVISION, "reference_inputs": reference}
    watch.require(c["kind"] == watch.PUBLISHED_BUILD, "unknown official C build source")
    upstream = c["upstream"]
    slot.binding(upstream["version"])
    inputs = {name: original_ref(root, ref) for name, ref in c["published_inputs"].items()}
    publication = {"source": upstream, "files": inputs}
    gate.check_publication_identity(publication, slot.published_reference)
    extracted = gate.unaliased_path(root, Path(c["source"]).relative_to(root).as_posix())
    watch.require(published_source.source_state(extracted, c["published_inputs"]) == upstream,
                  "signed package source changed since the recorded C build")
    return {"schema": 2, "published_reference": publication}


def build_provenance(root, rust_record, c, participants, implementation, *, rust_actor, c_artifact, profile):
    rust = watch.decode(gate.pinned_bytes(root, rust_record)[1])
    watch.require({row["name"] for row in c["commands"]} == {"meson-setup", "meson-build"}
                  and {row["name"] for row in c["tool_versions"]} == {"meson-version", "compiler-version"},
                  "requires the recorded official build and toolchain")
    watch.require(type(rust["schema"]) is int and rust["schema"] == watch.BUILD_SCHEMA and rust["kind"] == watch.BUILD_KIND
                  and type(rust["exit_code"]) is int and rust["exit_code"] == 0
                  and rust["host"] == c["host"] and rust["host"]["system"] == "Linux"
                  and rust["source_inputs"] == implementation,
                  "requires a successful, matching current native Rust build")
    c_binary = c["artifacts"][c_artifact]
    for ref, role in ((rust["binary"], rust_actor), (c_binary, "c_" + c_artifact)):
        owner = participants[role]
        watch.require(ref["path"] == owner["original"] and ref["sha256"] == owner["sha256"],
                      "compiled actor differs from the observed participant")
    built = [original_ref(root, ref) for ref in (
        rust["binary"], c_binary, {"path": c_binary["built_path"], "sha256": c_binary["sha256"]},
    )]
    for item in built:
        check_elf(gate.regular(root, item["path"]))
    cargo = original_ref(root, rust["cargo_log"])
    rustc = original_ref(root, rust["compiler"])
    lockfile = rust["lockfile"]
    watch.require(lockfile == {"path": str(gate.ROOT / "Cargo.lock"), "sha256": implementation["Cargo.lock"]},
                  "Rust build did not bind the current lockfile")
    # The workspace lockfile can be outside a private run directory. The source
    # map and checked build record retain that digest without inventing a copy.
    inputs = [original_ref(root, c["generated_config"]), cargo, rustc,
              original_ref(root, rust["cargo_stderr"])]
    for row in c["commands"] + c["tool_versions"]:
        watch.require(type(row["exit_code"]) is int and row["exit_code"] == 0,
                      "reference command did not exit successfully")
        inputs.append(original_ref(root, {"path": row["log"], "sha256": row["log_sha256"]}))
    for row in c["default_configurations"] + c["libraries"]:
        if not row.get("symlink"):
            inputs.append(original_ref(root, row))
    return {
        "profile": profile, "argv": rust["argv"], "toolchain": {"rustc": rustc, "host": rust["host"]},
        "binaries": built, "inputs": inputs, "receipt": rust_record,
    }


def capture_receipt(root, capture, source, slot, reference):
    selected = slot.watch_profile
    implementation = slot.implementation_inputs()
    observation = regular_ref(capture.run, root)
    run = watch.decode(gate.pinned_bytes(root, observation)[1])
    watch.require(run["selected_profile"] == "watch-initial-only" and run["status"] == "passed"
                  and run["watch_direction"] == selected.direction
                  and run["linux_image_capture"]["status"] == "matched-long-lived-actors",
                  "requires a successful Linux WATCH run for this direction with live actor images")
    run_root = root / Path(observation["path"]).parent
    c_record = run_ref(root, run_root, run["retained_reference_receipt"])
    c = watch.decode(gate.pinned_bytes(root, c_record)[1])
    provenance = reference_fields(root, c, source, slot, reference)
    build = build_provenance(root, regular_ref(capture.rust_build, root), c, run["participants"], implementation,
                             rust_actor=selected.rust_actor, c_artifact=selected.c_artifact, profile=selected.profile)
    processes = []
    artifacts = [c_record]
    raw_inputs = list(run["configurations"].values()) + run["persistent_dumps"]
    artifacts.extend(run_ref(root, run_root, item) for item in raw_inputs)
    for row in run["commands"]:
        actor, logs = actor_from_run(root, run_root, row)
        processes.append(actor)
        artifacts.extend(logs)
    receipt = {
        **provenance, "kind": "external-boundary-receipt", "requirement": selected.case,
        "profile": selected.profile, "direction": selected.direction, "adapter": watch.ADAPTER,
        "result": "pass", "implementation_inputs": implementation, "build": build,
        "processes": processes, "artifacts": artifacts, "observation": observation,
    }
    watch.verify(root, receipt)
    return receipt


def published_version(receipt):
    return receipt["published_reference"]["source"]["version"] if receipt["schema"] == 2 else None


def assemble(root, source, output, captures):
    root = root.resolve()
    directions = tuple(dict.fromkeys(item.direction for item in captures))
    watch.require(directions and set(directions) <= watch.PROFILES.keys(), "select reviewed WATCH directions")
    slots = ReviewedWatch.load_slots(directions, source)
    reference = gate.tracked_inputs(source) if source is not None else None
    receipts = []
    seen = set()
    for capture in captures:
        slot = slots[capture.direction]
        receipt = capture_receipt(root, capture, source, slot, reference)
        key = capture.direction, published_version(receipt)
        watch.require(key not in seen, "duplicate WATCH direction and reference source")
        seen.add(key)
        receipts.append((receipt, slot))
    watch.require((source is None or gate.tracked_inputs(source) == reference)
                  and all(slot.implementation_inputs() == receipt["implementation_inputs"]
                          for receipt, slot in receipts), "sources changed during receipt assembly")
    return export(root, output, receipts)


def export(root, output, receipts, *, record_prefix="watch"):
    """Retain only the frozen inputs needed by the offline verifier."""
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    try:
        records = []
        seen = set()
        for receipt, slot in receipts:
            direction = receipt["direction"]
            version = published_version(receipt)
            name = direction if version is None else f"{direction}-gnu-{version}"
            review = output / f"review-{name}.json"
            write_new(review, slot.binding(version))
            receipt["review"] = regular_ref(review, output)
            for ref in gate.receipt_files(receipt):
                if ref == receipt["review"] or ref["path"] in seen:
                    continue
                original = gate.regular(root, ref["path"])
                target = output / gate.relative(ref["path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                with original.open("rb") as stream, target.open("xb") as copy:
                    shutil.copyfileobj(stream, copy)
                seen.add(ref["path"])
            gate.verify_receipt_artifacts(receipt, output)
            record = output / f"{record_prefix}-{name}.json"
            write_new(record, receipt)
            records.append(regular_ref(record, output))
        index = output / "index.json"
        write_new(index, {"schema": 1, "kind": "external-release-evidence-index",
                          "requirements_sha256": receipts[0][1].requirements_sha256,
                          "records": records})
        return index
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("build-rust")
    build.add_argument("direction", choices=watch.PROFILES)
    build.add_argument("--output", type=Path, required=True)
    assembly = modes.add_parser("assemble")
    for argument in ("evidence-root", "output"):
        assembly.add_argument("--" + argument, type=Path, required=True)
    assembly.add_argument("--reference-source", type=Path, help="pinned checkout for any Git reference captures")
    assembly.add_argument("--capture", nargs=3, action="append", required=True,
                          metavar=("DIRECTION", "RUN_REPORT", "RUST_BUILD_REPORT"))
    args = parser.parse_args()
    if args.mode == "build-rust":
        print(record_build(args.output, args.direction))
    else:
        captures = [Capture(direction, Path(run), Path(build)) for direction, run, build in args.capture]
        print(assemble(args.evidence_root, args.reference_source, args.output, captures))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, gate.Invalid, subprocess.SubprocessError) as error:
        raise SystemExit(f"STATISTICS WATCH receipt refused: {error}")
