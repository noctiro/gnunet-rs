#!/usr/bin/env python3
"""Export a frozen Linux ARM lifecycle comparison as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

import arm_lifecycle_evidence as arm
from arm_lifecycle_build import staged_libraries, validate_build
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs(profile=arm):
    return ReviewedSlot.load(profile.CASE, profile.PROFILE, profile.ADAPTER, "C-to-Rust").implementation_inputs()


def build_provenance(root, rust_record, requirements):
    binaries = [original_ref(root, ref) for ref in requirements.binaries]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    inputs = [original_ref(root, ref) for ref in requirements.inputs]
    if requirements.watch_ref is not None:
        inputs.append(requirements.watch_ref)
    return {"profile": requirements.profile, "argv": requirements.argv, "binaries": binaries, "inputs": inputs,
            "toolchain": {"host": requirements.host, "rustc": original_ref(root, requirements.compiler)},
            "receipt": rust_record}


def assemble(root, source, rust_build, statistics_build, run, output, direction, *, profile=arm,
             statistics_directions=("C-to-Rust",), record_prefix="arm-explicit-lifecycle"):
    arm.require((statistics_build is not None) == (direction in statistics_directions),
                "wrong --rust-statistics-build for the selected ARM direction")
    root = root.resolve()
    slot = ReviewedSlot.load(profile.CASE, profile.PROFILE, profile.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": profile.CASE, "profile": profile.PROFILE,
               "adapter": profile.ADAPTER, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = arm.Artifacts(root, receipt)
    report = arm.decode(artifacts.read(receipt["observation"]))
    arm.require(report["source_revision"] == source_revision(), "ARM comparison used a different implementation checkout")
    row = profile.run_records(report, direction)
    artifacts.by_path = profile.retained_records(artifacts, report, row, direction)
    reference = arm.decode(artifacts.observed(arm.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = arm.decode(artifacts.read(rust_record))
    watch = None
    if statistics_build is not None:
        record = regular_ref(statistics_build, root)
        watch = record, arm.decode(artifacts.read(record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    processes, mapped = profile.require_runtime(artifacts, report, row, direction, staged_libraries(reference))
    requirements = profile.build_requirements(artifacts, receipt, report, reference, rust, watch, mapped)
    receipt.update(build=build_provenance(root, rust_record, requirements), processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    arm.require(profile.statistics_record(receipt) == requirements.watch_ref, "wrong native STATISTICS build receipt")
    validate_build(artifacts, receipt, requirements)
    arm.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                "sources changed while assembling ARM evidence")
    return export(root, output, [(receipt, slot)], record_prefix=record_prefix)


def main(profile=arm, description=__doc__, **options):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--rust-statistics-build", type=Path, help="the original native STATISTICS build for this direction")
    parser.add_argument("--direction", choices=profile.ACTORS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.rust_statistics_build,
                   args.run, args.output, args.direction, profile=profile, **options))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"ARM receipt refused: {error}")
