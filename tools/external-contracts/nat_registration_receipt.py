#!/usr/bin/env python3
"""Export a private Linux NAT registration direction as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

from arm_lifecycle_build import validate_build
from arm_lifecycle_receipt import build_provenance
import nat_registration_evidence as nat
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import export, reference_fields, regular_ref


def profile_inputs():
    case = nat.REVIEWED_CASES[nat.contract.PROFILE]
    return ReviewedSlot.load(case.requirement, case.profile, case.adapter, "C-to-Rust").implementation_inputs()


def assemble(root, source, rust_build, run, output, direction, comparison=nat.contract.PROFILE):
    root = root.resolve()
    case = nat.REVIEWED_CASES[comparison]
    review = ReviewedSlot.load(case.requirement, case.profile, case.adapter, direction, source)
    inputs = review.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": case.requirement, "profile": case.profile,
               "adapter": case.adapter, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = nat.Artifacts(root, receipt)
    report = nat.decode(artifacts.read(receipt["observation"]))
    nat.require(report["source_revision"] == source_revision(), "comparison used a different implementation revision")
    artifacts.by_path = nat.retained_records(artifacts, report, direction, comparison)
    reference = nat.decode(artifacts.observed(nat.reference_record(report)))
    native = regular_ref(rust_build, root)
    rust = nat.decode(artifacts.read(native))
    receipt.update(reference_fields(root, reference, source, review, tracked))
    processes, build = nat.project(artifacts, receipt, report, reference, rust)
    receipt.update(build=build_provenance(root, native, build), processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    validate_build(artifacts, receipt, build)
    nat.require(review.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                "sources changed during NAT evidence assembly")
    return export(root, output, [(receipt, review)], record_prefix=case.record_prefix)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path)
    parser.add_argument("--direction", choices=nat.contract.DIRECTIONS, required=True)
    parser.add_argument("--comparison-profile", choices=nat.REVIEWED_CASES, default=nat.contract.PROFILE)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, args.direction,
                   args.comparison_profile))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"NAT receipt refused: {error}")
