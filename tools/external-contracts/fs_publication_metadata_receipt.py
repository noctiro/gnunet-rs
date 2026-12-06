#!/usr/bin/env python3
"""Export the Linux FS publication metadata capture as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools"))
import fs_publication_metadata_evidence as fs
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(fs.CASE, fs.PROFILE, fs.ADAPTER, fs.DIRECTION).implementation_inputs()


def build_provenance(root, rust_record, reference, probe, report):
    rust = fs.decode(gate.pinned_bytes(root, rust_record)[1])
    binaries = [original_ref(root, ref) for ref in report["participants"].values()]
    for binary in binaries:
        check_elf(gate.regular(root, binary["path"]))
    compiler = original_ref(root, rust["compiler"])
    inputs = [compiler, *(original_ref(root, ref) for ref in (
        *(rust["actors"][role]["cargo_log"] for role in fs.RUST_TARGETS),
        *fs.c_build_refs(reference, probe),
    ))]
    return {"profile": fs.PROFILE, "argv": rust["actors"]["rust_publish"]["argv"],
            "toolchain": {"rustc": compiler, "host": rust["host"]},
            "binaries": binaries, "inputs": inputs, "receipt": rust_record}


def assemble(root, source, rust_build, run, output):
    root = root.resolve()
    slot = ReviewedSlot.load(fs.CASE, fs.PROFILE, fs.ADAPTER, fs.DIRECTION, source)
    implementation = slot.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    receipt = {"kind": "external-boundary-receipt", "requirement": fs.CASE, "profile": fs.PROFILE,
               "direction": fs.DIRECTION, "adapter": fs.ADAPTER, "result": "pass",
               "implementation_inputs": implementation, "observation": regular_ref(run, root), "artifacts": []}
    artifacts = fs.Artifacts(root, receipt)
    report = fs.decode(artifacts.read(receipt["observation"]))
    row = fs.run_records(report)
    artifacts.by_path = fs.retained_records(artifacts, report, row)
    reference = fs.decode(artifacts.observed(fs.reference_record(report)))
    probe = fs.decode(artifacts.observed(report["c_reader_build"]))
    receipt.update(reference_fields(root, reference, source, slot, tracked))
    receipt.update(build=build_provenance(root, regular_ref(rust_build, root), reference, probe, report),
                   artifacts=[{"path": name, "sha256": digest} for name, digest in sorted(artifacts.by_path.items())])
    libraries = fs.check_build(artifacts, receipt, report)
    receipt["processes"] = fs.processes(artifacts, report, row, libraries)
    fs.require(slot.implementation_inputs() == implementation
               and (source is None or gate.tracked_inputs(source) == tracked),
               "sources changed during FS publication metadata receipt assembly")
    return export(root, output, [(receipt, slot)], record_prefix="fs-publication-metadata")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "output", "run"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="the pinned checkout for a Git-origin run")
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, OSError, ValueError, KeyError, TypeError, IndexError, gate.Invalid) as error:
        raise SystemExit(f"FS publication metadata receipt refused: {error}")
