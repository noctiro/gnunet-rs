#!/usr/bin/env python3
"""Export one original mixed GNS peer observation for strict release review."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "ci" / "reference"))
sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from reference.daemon_compare.inputs import source_revision

from arm_lifecycle_build import validate_build
from arm_lifecycle_receipt import build_provenance
import gns_peer_evidence as gns
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import export, reference_fields, regular_ref


def assemble(root, source, rust_build, statistics_build, run, output, direction):
    root = root.resolve()
    slot = ReviewedSlot.load(gns.CASE, gns.PROFILE, gns.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    original = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": gns.CASE, "profile": gns.PROFILE,
               "adapter": gns.ADAPTER, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = gns.Artifacts(root, receipt)
    report, row, case = gns.read_capture(artifacts, receipt["observation"], receipt["direction"])
    gns.require(report["source_revision"] == source_revision(), "GNS peer comparison used another source checkout")
    artifacts.by_path = gns.retained_records(artifacts, report, row, case)
    reference = gns.decode(artifacts.observed(gns.reference_record(report)))
    rust_record, watch_record = (regular_ref(path, root) for path in (rust_build, statistics_build))
    rust = gns.decode(artifacts.read(rust_record))
    watch = watch_record, gns.decode(artifacts.read(watch_record))
    receipt.update(reference_fields(root, reference, source, slot, original))
    gns.require(receipt["schema"] == (1 if source is not None else 2), "wrong GNS peer reference origin")
    processes, mapped, used = gns.require_runtime(artifacts, report, row, case, reference)
    requirements = gns.build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, used, rust_record)
    receipt.update(build=build_provenance(root, rust_record, requirements), processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    gns.require(gns.statistics_record(receipt) == watch_record, "unrelated original STATISTICS service build")
    validate_build(artifacts, receipt, requirements)
    gns.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == original),
                "sources changed while assembling GNS peer evidence")
    return export(root, output, [(receipt, slot)], record_prefix=gns.ADAPTER)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "rust-statistics-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin comparison")
    parser.add_argument("--direction", choices=gns.local.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.rust_statistics_build,
                   args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"GNS peer receipt refused: {error}")
