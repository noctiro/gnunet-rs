#!/usr/bin/env python3
"""Export a frozen Linux CORE comparison as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

import core_self_evidence as core
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(core.CASE, core.PROFILE, core.ADAPTER, "C-to-Rust").implementation_inputs()


def build_provenance(root, rust_record, rust, report, profile, requirements):
    original, _, _ = requirements
    binaries = [original_ref(root, report["participants"][actor]) for actor in profile.actors.values()]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    inputs = [original_ref(root, ref) for ref in original]
    return {"profile": core.PROFILE, "argv": rust["actors"][profile.rust_actor]["argv"],
            "toolchain": {"host": rust["host"], "rustc": original_ref(root, rust["compiler"])},
            "binaries": binaries, "inputs": inputs, "receipt": rust_record}


def assemble(root, source, rust_build, run, output, direction):
    root = root.resolve()
    profile = core.DIRECTIONS[direction]
    slot = ReviewedSlot.load(core.CASE, core.PROFILE, core.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": core.CASE, "profile": core.PROFILE,
               "adapter": core.ADAPTER, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = core.Artifacts(root, receipt)
    report = core.decode(artifacts.read(receipt["observation"]))
    core.require(report["source_revision"] == source_revision(), "CORE comparison used a different implementation checkout")
    row = core.run_records(report, profile)
    artifacts.by_path = core.retained_records(artifacts, report, row, profile)
    reference = core.decode(artifacts.observed(core.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = core.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    processes, mapped = core.require_runtime(artifacts, report, row, profile, core.staged_libraries(reference))
    requirements = core.build_requirements(artifacts, receipt, report, reference, rust, profile, mapped)
    receipt.update(build=build_provenance(root, rust_record, rust, report, profile, requirements), processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    core.validate_build(artifacts, receipt, report, rust, profile, requirements)
    core.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                 "sources changed while assembling CORE evidence")
    return export(root, output, [(receipt, slot)], record_prefix="core-self")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--direction", choices=core.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"CORE receipt refused: {error}")
