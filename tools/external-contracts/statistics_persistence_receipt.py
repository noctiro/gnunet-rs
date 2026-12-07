#!/usr/bin/env python3
"""Export reviewed receipts from Linux STATISTICS database exchange runs."""

from __future__ import annotations

import argparse
from pathlib import Path

import release as gate
import statistics_persistence as persistence
from reviewed_slot import ReviewedCatalog
from statistics_watch_initial import decode, require
from statistics_watch_receipt import (actor_from_run, build_provenance, export, published_version,
                                      reference_fields, regular_ref, run_ref)


def reviewed_slots(source=None):
    catalog = ReviewedCatalog.load(source)
    return {direction: catalog.slot(persistence.case(direction), persistence.PROFILE, persistence.ADAPTER, direction)
            for direction in persistence.DIRECTIONS}


def capture_receipt(root, path, rust_build, source, slots, reference):
    observation = regular_ref(path, root)
    run = decode(gate.pinned_bytes(root, observation)[1])
    require(run["kind"] == persistence.RUN_KIND and run["selected_profile"] == persistence.RUN_PROFILE
            and run["status"] == "passed", "requires a successful persistence capture")
    coverage = run.get("linux_image_capture")
    require(isinstance(coverage, dict) and coverage.get("status") == "matched-long-lived-actors",
            "missing live persistence daemon images")
    slot = slots[run["storage_direction"]]
    implementation = slot.implementation_inputs()
    run_root = root / Path(observation["path"]).parent
    c_record = run_ref(root, run_root, run["retained_reference_receipt"])
    c = decode(gate.pinned_bytes(root, c_record)[1])
    provenance = reference_fields(root, c, source, slot, reference)
    service = persistence.ServiceBuild
    build = build_provenance(root, rust_build, c, run["participants"], persistence.build_sources(implementation),
                             rust_actor=service.rust_actor, c_artifact=service.c_artifact, profile=persistence.PROFILE)
    processes, artifacts = [], [c_record]
    artifacts.extend(run_ref(root, run_root, item)
                     for item in (*run["configurations"].values(), *run["persistent_dumps"]))
    for row in run["commands"]:
        actor, logs = actor_from_run(root, run_root, row)
        processes.append(actor)
        artifacts.extend(logs)
    receipt = {**provenance, "kind": "external-boundary-receipt", "requirement": slot.case["id"],
               "profile": persistence.PROFILE, "direction": slot.direction, "adapter": persistence.ADAPTER,
               "result": "pass", "implementation_inputs": implementation, "build": build,
               "processes": processes, "artifacts": artifacts, "observation": observation}
    if not gate.local_result_enabled():
        persistence.verify(root, receipt)
    return receipt, slot


def assemble(root, source, rust_build, observations, output):
    root = root.resolve()
    slots = reviewed_slots(source)
    checkout = next(iter(slots.values()))
    reference = checkout.pinned_inputs(source)
    rust_build = regular_ref(rust_build, root)
    receipts = [capture_receipt(root, path, rust_build, source, slots, reference) for path in observations]
    keys = {(slot.direction, published_version(receipt)) for receipt, slot in receipts}
    require(receipts and len(keys) == len(receipts), "missing or duplicate persistence captures")
    require(checkout.pinned_inputs(source) == reference, "reference sources changed during assembly")
    require(all(slot.implementation_inputs() == receipt["implementation_inputs"] for receipt, slot in receipts),
            "implementation sources changed during assembly")
    return export(root, output, receipts, record_prefix="persistence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("evidence-root", "rust-build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, help="pinned checkout for any Git reference captures")
    parser.add_argument("--run", type=Path, action="append", required=True)
    args = parser.parse_args()
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, gate.Invalid) as error:
        raise SystemExit(f"STATISTICS persistence receipt refused: {error}")
