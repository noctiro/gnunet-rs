#!/usr/bin/env python3
"""Export the frozen Linux FS scanner comparison as reviewed release evidence."""

import argparse
from pathlib import Path
import sys

import release as gate

sys.path.insert(0, str(gate.ROOT / "tools" / "ci" / "reference"))
import fs_directory_scanner_evidence as fs
from reviewed_slot import ReviewedSlot
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def profile_inputs():
    return ReviewedSlot.load(fs.CASE, fs.PROFILE, fs.ADAPTER, fs.DIRECTION).implementation_inputs()


def logs(rows):
    return ({"path": row["log"], "sha256": row["log_sha256"]} for row in rows)


def build_provenance(root, rust_record, reference, probe, report):
    rust = fs.decode(gate.pinned_bytes(root, rust_record)[1])
    compiler = original_ref(root, rust["compiler"])
    binaries = [original_ref(root, report["participants"][role]) for role in ("c_probe", "rust_helper")]
    for binary in binaries:
        check_elf(gate.regular(root, binary["path"]))
    inputs = [compiler, *(original_ref(root, ref) for ref in (
        rust["cargo_log"], reference["generated_config"], *reference[fs.RUN_PROFILE]["generated_configurations"],
        *logs(reference["commands"]), *logs(reference["tool_versions"]), *logs(probe["commands"]),
        *fs.official_build_libraries(reference, probe),
    ))]
    return {"profile": fs.PROFILE, "argv": rust["argv"], "toolchain": {"rustc": compiler, "host": rust["host"]},
            "binaries": binaries, "inputs": inputs, "receipt": rust_record}


def assemble(root, source, rust_build, run, output):
    root = root.resolve()
    binding = ReviewedSlot.load(fs.CASE, fs.PROFILE, fs.ADAPTER, fs.DIRECTION, source)
    inputs = binding.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None
    observation = regular_ref(run, root)
    receipt = {"kind": "external-boundary-receipt", "requirement": fs.CASE, "profile": fs.PROFILE,
               "direction": fs.DIRECTION, "adapter": fs.ADAPTER, "result": "pass",
               "implementation_inputs": inputs, "observation": observation, "artifacts": []}
    artifacts = fs.Artifacts(root, receipt)
    report = fs.decode(artifacts.read(observation))
    verified = fs.capture(artifacts, report)
    artifacts.by_path = fs.frozen_artifacts(artifacts, verified)
    reference = fs.decode(artifacts.observed({"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}))
    probe = fs.decode(artifacts.observed(report["c_probe_build"]))
    receipt.update(reference_fields(root, reference, source, binding, tracked))
    receipt.update(build=build_provenance(root, regular_ref(rust_build, root), reference, probe, report),
                   processes=fs.scanner_processes(artifacts, verified),
                   artifacts=[{"path": name, "sha256": digest} for name, digest in sorted(artifacts.by_path.items())])
    fs.check_build(artifacts, receipt, report)
    fs.require(binding.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
               "sources changed during FS scanner receipt assembly")
    return export(root, output, [(receipt, binding)], record_prefix="fs-directory-scanner")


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
        raise SystemExit(f"FS scanner receipt refused: {error}")
