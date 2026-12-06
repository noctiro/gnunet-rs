#!/usr/bin/env python3
"""Export the original direct Linux NAT-TEST challenge for release review."""

import argparse
from pathlib import Path
import sys

import release as gate

for directory in ("tools/reference", "tools/ci/reference"):
    sys.path.insert(0, str(gate.ROOT / directory))
from reference.daemon_compare.inputs import source_revision

from arm_lifecycle_receipt import build_provenance
import nat_test_evidence as nat
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import export, reference_fields, regular_ref


def load_review(selection, source=None):
    return ReviewedSlot.load(selection.case, selection.profile, nat.ADAPTER, nat.DIRECTION, source)


def profile_inputs():
    # Both protocols use the same native build and verifier.
    inputs = load_review(nat.Selection("tcp")).implementation_inputs()
    nat.require(load_review(nat.Selection("udp")).implementation_inputs() == inputs,
                "direct NAT-TEST protocols must bind the same build inputs")
    return inputs


def assemble(root, source, rust_build, run, output, selection):
    root = root.resolve()
    review = load_review(selection, source)
    inputs = review.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", **selection.identity, "result": "pass",
               "implementation_inputs": inputs, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = nat.Artifacts(root, receipt)
    report = nat.decode(artifacts.read(receipt["observation"]))
    nat.require(report["source_revision"] == source_revision(), "NAT-TEST run used a different implementation checkout")
    row = nat.run_records(report, selection)
    artifacts.by_path = nat.retained_records(artifacts, report, row, selection)
    reference = nat.decode(artifacts.observed(nat.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = nat.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, review, tracked))
    processes, requirements = nat.project(artifacts, receipt, report, row, selection, reference, rust)
    receipt.update(processes=processes, build=build_provenance(root, rust_record, requirements),
                   artifacts=[{"path": name, "sha256": digest} for name, digest in sorted(artifacts.by_path.items())])
    nat.validate_build(artifacts, receipt, requirements)
    nat.require(review.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                "sources changed while assembling NAT-TEST evidence")
    return export(root, output, [(receipt, review)], record_prefix=f"nat-test-direct-{selection.protocol}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the original pinned C checkout for a Git-origin run")
    parser.add_argument("--protocol", choices=nat.PROTOCOLS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output,
                   nat.Selection(args.protocol)))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"NAT-TEST receipt refused: {error}")
