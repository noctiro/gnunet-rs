#!/usr/bin/env python3
"""Export a captured Linux PILS comparison as reviewed evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

import pils_evidence as pils
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(pils.CASE, pils.PROFILE, pils.ADAPTER, "C-to-Rust").implementation_inputs()


def assemble(root, source, rust_build, run, output, direction):
    root = root.resolve()
    slot = ReviewedSlot.load(pils.CASE, pils.PROFILE, pils.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": pils.CASE, "profile": pils.PROFILE,
               "adapter": pils.ADAPTER, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = pils.Artifacts(root, receipt)
    report = pils.decode(artifacts.read(receipt["observation"]))
    pils.require(report["source_revision"] == source_revision(), "PILS comparison used a different implementation checkout")
    row = pils.run_records(report, direction)
    artifacts.by_path = pils.retained_records(artifacts, report, row, direction)
    reference = pils.decode(artifacts.observed(pils.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = pils.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    processes, mapped = pils.require_runtime(artifacts, report, row, direction, pils.staged_libraries(reference))
    required = pils.build_requirements(artifacts, receipt, report, reference, rust, direction, mapped)
    binaries = [original_ref(root, report["participants"][role]) for role in pils.DIRECTIONS[direction]]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    actor = "rust_service" if direction == "C-to-Rust" else "rust_client"
    receipt["build"] = {"profile": pils.PROFILE, "argv": rust["actors"][actor]["argv"],
                        "toolchain": {"host": rust["host"], "rustc": original_ref(root, rust["compiler"])},
                        "binaries": binaries, "inputs": [original_ref(root, ref) for ref in required[0]],
                        "receipt": rust_record}
    receipt.update(processes=processes, artifacts=[{"path": name, "sha256": sha}
                   for name, sha in sorted(artifacts.by_path.items())])
    pils.validate_build(artifacts, receipt, report, rust, direction, required)
    pils.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                 "sources changed while assembling PILS evidence")
    return export(root, output, [(receipt, slot)], record_prefix="pils-operations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--direction", choices=pils.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"PILS receipt refused: {error}")
