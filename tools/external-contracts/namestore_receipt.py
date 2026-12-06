#!/usr/bin/env python3
"""Export one frozen Linux NAMESTORE SQLite comparison as release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

for directory in ("tools", "tools/reference"):
    sys.path.insert(0, str(gate.ROOT / directory))
from daemon_compare.inputs import source_revision

import namestore_evidence as evidence
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    direction = next(iter(evidence.DIRECTIONS))
    return ReviewedSlot.load(evidence.CASE, evidence.PROFILE, evidence.ADAPTER, direction).implementation_inputs()


def assemble(root, source, rust_build, run, output, direction):
    root = root.resolve()
    slot = ReviewedSlot.load(evidence.CASE, evidence.PROFILE, evidence.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": evidence.CASE,
               "profile": evidence.PROFILE, "adapter": evidence.ADAPTER, "direction": direction,
               "result": "pass", "implementation_inputs": inputs, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = evidence.Artifacts(root, receipt)
    report = evidence.decode(artifacts.read(receipt["observation"]))
    revision = source_revision()
    evidence.require(report["source_revision"] == revision, "NAMESTORE comparison used a different checkout")
    row = evidence.run_records(report, direction)
    artifacts.by_path = evidence.retained_records(artifacts, report, row, direction)
    reference = evidence.decode(artifacts.observed(evidence.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = evidence.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    build, processes = evidence.project(artifacts, receipt, report, reference, rust, row, direction)

    binaries = [original_ref(root, ref) for ref in build.binaries]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    receipt.update(build={"profile": evidence.PROFILE, "argv": build.argv,
                          "toolchain": {"host": build.host, "rustc": original_ref(root, build.compiler)},
                          "binaries": binaries, "inputs": [original_ref(root, ref) for ref in build.inputs],
                          "receipt": rust_record}, processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    evidence.validate_build(artifacts, receipt, build)
    evidence.require(source_revision() == revision and slot.implementation_inputs() == inputs
                     and (source is None or gate.tracked_inputs(source) == tracked),
                     "sources changed while assembling NAMESTORE evidence")
    return export(root, output, [(receipt, slot)], record_prefix="namestore-sqlite-recovery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--direction", choices=evidence.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"NAMESTORE receipt refused: {error}")
