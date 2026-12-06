"""Resolve a reviewed single-operation slot for a receipt assembler."""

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
    published_reference: dict

    @classmethod
    def load(cls, case, profile, adapter, direction, source=None):
        requirements, survey, _, lock = gate.read_requirements()
        catalog = gate.reviewed_additions(requirements, survey, gate.semantic_summaries(requirements, survey),
                                          gate.DATA, source)
        gate.need(catalog is not None, "evidence assembly requires a pinned release review")
        return cls(*(gate.indexed(catalog[key], "reviewed " + key)[name]
                     for key, name in (("cases", case), ("profiles", profile), ("adapters", adapter))),
                   direction, survey["paths"], lock["requirements_sha256"], catalog["published_reference"])

    def implementation_inputs(self):
        return gate.implementation_inputs(gate.ROOT, self.profile["implementation_inputs"])

    def binding(self, version=None):
        slot = {"profile": self.profile["id"], "adapter": self.adapter["id"], "direction": self.direction}
        publication = None
        if version is not None:
            publication = self.published_reference
            gate.need(publication["version"] == version, "unreviewed published package version")
            slot["published_release"] = version
        gate.need(slot in self.case["evidence_slots"], "unreviewed evidence slot")
        return gate.evidence_review(self.case, self.profile, self.direction, self.adapter, publication)
