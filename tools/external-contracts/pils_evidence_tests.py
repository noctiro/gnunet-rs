"""Controls for PILS direction and frozen actor provenance."""

from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

import release
import pils_evidence as pils
from reference.daemon_compare.identity import write_peer_config
from reviewed_slot import ReviewedCatalog, ReviewedSlot


class PilsEvidence(unittest.TestCase):
    def test_catalog_requires_four_distinct_slots(self):
        digests = set()
        for direction in pils.DIRECTIONS:
            slot = ReviewedSlot.load(pils.CASE, pils.PROFILE, pils.ADAPTER, direction)
            pinned = slot.binding_digest()
            signed = slot.binding_digest(slot.published_reference["version"])
            digests.update((pinned, signed))
            self.assertIn("adapters/pils-std/examples/pils-client.rs", slot.implementation_inputs())
            with self.assertRaises(release.Invalid):
                slot.binding_digest("0.0.0")
        self.assertEqual(len(digests), 4)

    def test_package_only_review_cannot_bind_a_git_receipt(self):
        catalog = ReviewedCatalog.load()
        published = [row for row in catalog.cases[pils.CASE]["evidence_slots"] if "published_release" in row]
        case = dict(catalog.cases[pils.CASE], evidence_slots=published)
        catalog = replace(catalog, cases={pils.CASE: case})
        slot = catalog.slot(pils.CASE, pils.PROFILE, pils.ADAPTER, "C-to-Rust")
        release.digest(slot.binding_digest(catalog.published_reference["version"]))
        with self.assertRaisesRegex(release.Invalid, "unreviewed evidence slot"):
            slot.binding_digest()

    def test_private_unix_configuration_excludes_a_tcp_service(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / pils.CONFIG
            runtime = Path("/tmp/gn-pils-example")
            write_peer_config(file, runtime, runtime / "peer.key", ("pils",))
            raw = file.read_bytes()
            pils.check_configuration(raw, runtime)
            with self.assertRaisesRegex(ValueError, "private PILS configuration"):
                pils.check_configuration(raw.replace(b"PORT = 0", b"PORT = 1234"), runtime)
            with self.assertRaisesRegex(ValueError, "private PILS configuration"):
                pils.check_configuration(raw.replace(b"HOSTNAME = localhost\n", b""), runtime)

    def test_mapped_c_library_is_not_a_rust_data_plane(self):
        stem = pils.UTIL_LIBRARY[1]
        path = f"/tmp/gn-pils-install/lib/{stem}.so.0"
        record = {"path": f"/tmp/gn-pils-build/{stem}.so.0", "sha256": "1" * 64}
        mappings = [{"mapped_path": path, "artifact": {"sha256": record["sha256"]}}]
        self.assertEqual(pils.check_libraries(mappings, {path: record}, "c_service"), {path: record})
        with self.assertRaisesRegex(ValueError, "unbound C library"):
            pils.check_libraries(mappings, {path: record}, "rust_service")
        unrelated = deepcopy(mappings)
        unrelated[0]["mapped_path"] = f"/tmp/substitute/{stem}.so.0"
        with self.assertRaisesRegex(ValueError, "unbound C library"):
            pils.check_libraries(unrelated, {path: record}, "c_service")

    def test_failed_or_incomplete_direction_cannot_enter_assembly(self):
        participants = sorted(pils.C_ACTORS.keys() | pils.RUST_TARGETS.keys() | {"c_client"})
        row = {"status": "passed", "commands": [{"name": role} for role in pils.ROLES],
               "cleanup_errors": [], "owned_runtime_removed": True}
        report = {"kind": pils.KIND, "schema": 1, "reference_profile": pils.RUN_PROFILE, "status": "failed",
                  "source_revision": "1" * 40, "rust_build": dict.fromkeys(pils.RUST_TARGETS),
                  "participants": {role: {"sha256": str(index) * 64} for index, role in enumerate(participants)},
                  "directions": {"C-to-Rust": row, "Rust-to-C": {"status": "failed"}}}
        self.assertIs(pils.run_records(report, "C-to-Rust"), row)
        with self.assertRaisesRegex(ValueError, "incomplete PILS comparison"):
            pils.run_records(report, "Rust-to-C")
        row["commands"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete PILS comparison"):
            pils.run_records(report, "C-to-Rust")


if __name__ == "__main__":
    unittest.main()
