#!/usr/bin/env python3
"""Export the original Linux private GNS lookup as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from reference.daemon_compare.inputs import source_revision

from arm_lifecycle_receipt import build_provenance
import gns_local_evidence as gns
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import export, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(gns.CASE, gns.PROFILE, gns.ADAPTER, gns.WATCH_DIRECTION).implementation_inputs()


def assemble(root, source, rust_build, statistics_build, run, output, direction):
    gns.require((statistics_build is not None) == (direction == gns.WATCH_DIRECTION),
                "only C-to-Rust requires --rust-statistics-build")
    root = root.resolve()
    slot = ReviewedSlot.load(gns.CASE, gns.PROFILE, gns.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": gns.CASE, "profile": gns.PROFILE,
               "adapter": gns.ADAPTER, "direction": direction, "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = gns.Artifacts(root, receipt)
    report = gns.decode(artifacts.read(receipt["observation"]))
    gns.require(report["source_revision"] == source_revision(), "GNS comparison used a different implementation checkout")
    row = gns.run_row(report, direction)
    artifacts.by_path = gns.retained_records(artifacts, report, row, direction)
    reference = gns.decode(artifacts.observed(gns.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = gns.decode(artifacts.read(rust_record))
    watch = None
    if statistics_build is not None:
        original = regular_ref(statistics_build, root)
        watch = (original, gns.decode(artifacts.read(original)))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    processes, mapped, used = gns.require_runtime(artifacts, report, row, direction, gns.c_build_libraries(reference))
    requirements = gns.build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, used)
    receipt.update(build=build_provenance(root, rust_record, requirements), processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    gns.require(gns.statistics_record(receipt) == requirements.watch_ref, "wrong original STATISTICS build receipt")
    gns.validate_build(artifacts, receipt, requirements)
    gns.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                "sources changed while assembling GNS evidence")
    return export(root, output, [(receipt, slot)], record_prefix="gns-local-lookup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--rust-statistics-build", type=Path, help="the original C-to-Rust STATISTICS WATCH build")
    parser.add_argument("--direction", choices=gns.local.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.rust_statistics_build,
                   args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"GNS receipt refused: {error}")
