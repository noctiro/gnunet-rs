#!/usr/bin/env python3
"""Export one frozen Linux DATASTORE SQLite comparison as release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision

import datastore_evidence as datastore
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(datastore.CASE, datastore.PROFILE, datastore.ADAPTER, "C-to-Rust").implementation_inputs()


def assemble(root, source, rust_build, run, output, direction):
    root = root.resolve()
    slot = ReviewedSlot.load(datastore.CASE, datastore.PROFILE, datastore.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": datastore.CASE,
               "profile": datastore.PROFILE, "adapter": datastore.ADAPTER, "direction": direction,
               "result": "pass", "implementation_inputs": inputs, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = datastore.Artifacts(root, receipt)
    report = datastore.decode(artifacts.read(receipt["observation"]))
    datastore.require(report["source_revision"] == source_revision(), "DATASTORE comparison used a different checkout")
    row = datastore.run_records(report, direction)
    artifacts.by_path = datastore.retained_records(artifacts, report, row, direction)
    reference = datastore.decode(artifacts.observed(datastore.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = datastore.decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    processes, mapped = datastore.require_runtime(artifacts, report, row, direction, datastore.staged_libraries(reference))
    build = datastore.build_requirements(artifacts, receipt, report, reference, rust, direction, mapped)
    binaries = [original_ref(root, ref) for ref in build.binaries]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    receipt.update(build={"profile": datastore.PROFILE, "argv": build.argv,
                          "toolchain": {"host": build.host, "rustc": original_ref(root, build.compiler)},
                          "binaries": binaries, "inputs": [original_ref(root, ref) for ref in build.inputs],
                          "receipt": rust_record}, processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    datastore.validate_build(artifacts, receipt, build)
    datastore.require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
                      "sources changed while assembling DATASTORE evidence")
    return export(root, output, [(receipt, slot)], record_prefix="datastore-sqlite")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--direction", choices=datastore.DIRECTIONS, required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, args.direction))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"DATASTORE receipt refused: {error}")
