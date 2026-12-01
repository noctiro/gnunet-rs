#!/usr/bin/env python3
"""Export reviewed receipts from Linux STATISTICS database exchange runs."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

import release as gate
import statistics_persistence as persistence
from statistics_watch_initial import decode, require
from statistics_watch_receipt import (actor_from_run, build_provenance, export, published_version,
                                      reference_fields, regular_ref, run_ref)


@dataclass(frozen=True)
class ReviewedPersistence:
    direction: str
    case: dict
    profile: dict
    adapter: dict
    reference_inputs: dict
    requirements_sha256: str
    published_reference: dict | None

    @classmethod
    def load_slots(cls, source=None):
        requirements, survey, _, lock = gate.read_requirements()
        catalog = gate.reviewed_additions(requirements, survey, gate.semantic_summaries(requirements, survey),
                                          gate.DATA, source)
        require(catalog is not None, "persistence needs a pinned release review")
        cases = gate.indexed(catalog["cases"], "reviewed case")
        profile = gate.indexed(catalog["profiles"], "reviewed profile")[persistence.PROFILE]
        adapter = gate.indexed(catalog["adapters"], "reviewed adapter")[persistence.ADAPTER]
        return {direction: cls(direction, cases[persistence.case(direction)], profile, adapter,
                               survey["paths"], lock["requirements_sha256"], catalog.get("published_reference"))
                for direction in persistence.DIRECTIONS}

    def implementation_inputs(self):
        return gate.implementation_inputs(gate.ROOT, self.profile["implementation_inputs"])

    def binding(self, version=None):
        slot = {"profile": persistence.PROFILE, "direction": self.direction, "adapter": persistence.ADAPTER}
        origin = None
        if version is not None:
            origin = self.published_reference
            require(origin is not None and origin["version"] == version, "unreviewed signed package")
            slot["published_release"] = version
        require(slot in self.case["evidence_slots"], "unreviewed persistence evidence slot")
        return gate.evidence_review(self.case, self.profile, self.direction, self.adapter, origin)


def capture_receipt(root, path, rust_build, source, slots, reference):
    observation = regular_ref(path, root)
    run = decode(gate.pinned_bytes(root, observation)[1])
    require(run["kind"] == persistence.RUN_KIND and run["selected_profile"] == persistence.RUN_PROFILE
            and run["status"] == "passed", "requires a successful persistence capture")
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
    persistence.verify(root, receipt)
    return receipt, slot


def assemble(root, source, rust_build, observations, output):
    root = root.resolve()
    slots = ReviewedPersistence.load_slots(source)
    reference = gate.tracked_inputs(source) if source is not None else None
    rust_build = regular_ref(rust_build, root)
    receipts = [capture_receipt(root, path, rust_build, source, slots, reference) for path in observations]
    keys = {(slot.direction, published_version(receipt)) for receipt, slot in receipts}
    require(receipts and len(keys) == len(receipts), "missing or duplicate persistence captures")
    require(source is None or gate.tracked_inputs(source) == reference, "reference sources changed during assembly")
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
