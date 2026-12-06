#!/usr/bin/env python3
"""Assemble frozen Linux direct peer observations for release review."""

import argparse
from pathlib import Path
import sys

import release as gate

for directory in ("tools/reference", "tools/ci/reference"):
    sys.path.insert(0, str(gate.ROOT / directory))
from reference.daemon_compare.inputs import source_revision

import direct_peer_evidence as peer
from arm_lifecycle_receipt import build_provenance
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import export, reference_fields, regular_ref


def load_review(selection, source=None):
    slot = selection.identity
    return ReviewedSlot.load(slot["requirement"], slot["profile"], slot["adapter"], slot["direction"], source)


def profile_inputs(transport):
    # Both address families run the same native executables.
    return load_review(peer.Selection(transport, 4, "C-to-Rust")).implementation_inputs()


def assemble(root, source, rust_build, run, output, selection, replay):
    root = root.resolve()
    review = load_review(selection, source)
    inputs = review.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", **selection.identity, "result": "pass",
               "implementation_inputs": inputs, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = peer.Artifacts(root, receipt)
    report = peer.decode(artifacts.read(receipt["observation"]))
    peer.require(report["source_revision"] == source_revision(), "peer run used a different implementation checkout")
    row = peer.run_records(report, selection)
    artifacts.by_path = peer.retained_records(artifacts, report, row, selection, replay)
    reference = peer.decode(artifacts.observed(peer.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = peer.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, review, tracked))
    processes, requirements = peer.project(artifacts, receipt, report, row, selection, reference, rust)
    receipt.update(processes=processes, build=build_provenance(root, rust_record, requirements),
                   artifacts=[{"path": name, "sha256": digest} for name, digest in sorted(artifacts.by_path.items())])
    peer.validate_build(artifacts, receipt, requirements)
    peer.require(review.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                 "sources changed while assembling peer evidence")
    return export(root, output, [(receipt, review)], record_prefix=f"peer-{selection.transport}-ipv{selection.family}")


def main(transport, replay):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--family", type=int, choices=(4, 6), required=True)
    parser.add_argument("--direction", choices=peer.DIALERS, required=True)
    args = parser.parse_args()
    selection = peer.Selection(transport, args.family, args.direction)
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, selection, replay))


def cli(transport, replay):
    try:
        main(transport, replay)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"{transport.upper()} peer receipt refused: {error}")
