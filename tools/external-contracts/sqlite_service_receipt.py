"""Assemble reviewed private Linux SQLite service recovery receipts."""

import argparse
from pathlib import Path
import sys

import release as gate
from reviewed_slot import ReviewedSlot
from statistics_watch_initial import Artifacts, decode, require
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref

sys.path.insert(0, str(gate.ROOT / "tools" / "reference"))
from daemon_compare.inputs import source_revision


def profile_inputs(evidence):
    direction = next(iter(evidence.DIRECTIONS))
    return ReviewedSlot.load(evidence.CASE, evidence.PROFILE, evidence.ADAPTER, direction).implementation_inputs()


def assemble(evidence, build_profile, record_prefix, root, source, rust_build, run, output, direction):
    root = root.resolve()
    slot = ReviewedSlot.load(evidence.CASE, evidence.PROFILE, evidence.ADAPTER, direction, source)
    inputs = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": evidence.CASE,
               "profile": evidence.PROFILE, "adapter": evidence.ADAPTER, "direction": direction,
               "result": "pass", "implementation_inputs": inputs, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = Artifacts(root, receipt)
    report = decode(artifacts.read(receipt["observation"]))
    require(report["source_revision"] == source_revision(), "SQLite comparison used a different checkout")
    row = evidence.run_records(report, direction)
    artifacts.by_path = evidence.retained_records(artifacts, report, row, direction)
    reference = decode(artifacts.observed(evidence.reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    staged, aliases = build_profile.library_files(reference)
    processes, mapped = evidence.require_runtime(artifacts, report, row, direction, staged)
    build = build_profile.build_requirements(artifacts, receipt, report, reference, rust, direction, mapped, aliases)
    binaries = [original_ref(root, ref) for ref in build.binaries]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    receipt.update(build={"profile": evidence.PROFILE, "argv": build.argv,
                          "toolchain": {"host": build.host, "rustc": original_ref(root, build.compiler)},
                          "binaries": binaries, "inputs": [original_ref(root, ref) for ref in build.refs],
                          "receipt": rust_record}, processes=processes,
                   artifacts=[{"path": path, "sha256": digest} for path, digest in sorted(artifacts.by_path.items())])
    build_profile.validate_build(artifacts, receipt, build)
    require(slot.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
            "sources changed while assembling SQLite evidence")
    return export(root, output, [(receipt, slot)], record_prefix=record_prefix)


def main(description, evidence, assemble_slot):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned upstream checkout for a Git-origin run")
    parser.add_argument("--direction", choices=evidence.DIRECTIONS, required=True)
    args = parser.parse_args()
    try:
        print(assemble_slot(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output,
                            args.direction))
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"{evidence.PROFILE} receipt refused: {error}")
