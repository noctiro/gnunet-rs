"""Resolve receipt slots from the pinned release review."""

from __future__ import annotations

from dataclasses import dataclass

import release as gate


@dataclass(frozen=True)
class ReviewedSlot:
    case: dict
    profile: dict
    adapter: dict
    direction: str
    reference_inputs: dict
    requirements_sha256: str
    published_reference: dict | None

    @staticmethod
    def load(case, profile, adapter, direction, source=None):
        return ReviewedCatalog.load(source).slot(case, profile, adapter, direction)

    def implementation_inputs(self):
        return gate.implementation_inputs(gate.ROOT, self.profile["implementation_inputs"])

    def pinned_inputs(self, source):
        if source is None:
            return None
        # The local gate checks the checkout before and after the whole run.
        return self.reference_inputs if gate.local_result_enabled() else gate.tracked_inputs(source)

    def _selection(self):
        return {"profile": self.profile["id"], "adapter": self.adapter["id"], "direction": self.direction}

    def binding_digest(self, version=None):
        slot = self._selection()
        publication = None
        if version is not None:
            publication = self.published_reference
            gate.need(publication is not None and publication["version"] == version,
                      "unreviewed published package version")
            slot["published_release"] = version
        gate.need(slot in self.case["evidence_slots"], "unreviewed evidence slot")
        return gate.slot_binding_digest(self.case, self.profile, self.direction, self.adapter, publication)


@dataclass(frozen=True)
class ReviewedCatalog:
    cases: dict
    profiles: dict
    adapters: dict
    reference_inputs: dict
    requirements_sha256: str
    published_reference: dict | None

    @classmethod
    def load(cls, source=None):
        snapshot = gate.ReviewSnapshot()
        requirements, survey, lock = gate.read_requirements(snapshot=snapshot)
        drafts = gate.semantic_summaries(requirements, survey, snapshot=snapshot)
        live_source = None if gate.local_result_enabled() else source
        catalog = gate.reviewed_additions(requirements, survey, drafts, gate.DATA, live_source, snapshot=snapshot)
        gate.need(catalog is not None, "evidence assembly requires a pinned release review")
        return cls(gate.indexed(catalog["cases"], "reviewed case"),
                   gate.indexed(catalog["profiles"], "reviewed profile"),
                   gate.indexed(catalog["adapters"], "reviewed adapter"),
                   survey["paths"], lock["requirements_sha256"], catalog.get("published_reference"))

    def slot(self, case, profile, adapter, direction):
        """Resolve the topology; a capture determines the origin at binding."""
        slot = ReviewedSlot(self.cases[case], self.profiles[profile], self.adapters[adapter], direction,
                            self.reference_inputs, self.requirements_sha256, self.published_reference)
        selection = slot._selection()
        gate.need(any(all(row[key] == value for key, value in selection.items())
                      for row in slot.case["evidence_slots"]), "unreviewed evidence topology")
        return slot
