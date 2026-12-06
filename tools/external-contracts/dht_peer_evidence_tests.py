"""Check the release projection against both original DHT peer lifecycles."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from reference_test_support import configure_reference_imports

configure_reference_imports()

import dht_evidence as common
import dht_peer_evidence as dht
from dht_sqlite_evidence_tests import ref, reference_libraries
from reference.linux_image_mappings import STORE
from test_dht_peer_result import direct_peer_fixture, retain


class DhtPeerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = self.root / "comparison"
        self.run.mkdir()
        self.slot = dht.PeerSlot("C-to-Rust")
        self.row = {"nodes": {"c": {}, "rust": {}}, "status": "passed"}
        self.report = {
            "schema": 1, "kind": "official-c-dht", "reference_profile": "dht", "status": "passed",
            "source_revision": "a" * 40, "network": {"parent_netns": 101, "netns": 102},
            "participants": {}, "cases": {dht.DHT_PEERS: self.row},
        }
        direct_peer_fixture(self.run, self.row, self.report["participants"])
        self.report["reference_receipt_sha256"] = retain(self.run, "reference-build.json", b"{}")["sha256"]
        self.report["rust_build"] = {actor: retain(self.run, name + ".cargo.jsonl", b"test build")
                                     for actor, (_, name, _) in common.RUST_TARGETS.items()}
        self.reference = reference_libraries()
        self.staged = common.stage_c_libraries(self.reference)
        self.util = self.reference["libraries"][0]
        self.heap = next(item for item in self.reference["dht"]["plugins"] if item["path"].endswith(common.HEAP_PLUGIN))
        self.sqlite = next(item for item in self.reference["dht"]["plugins"] if item["path"].endswith(common.SQLITE_PLUGIN))
        for command in self.row["nodes"]["c"]["commands"]:
            if "ready_images" in command:
                self.attach(command, self.util)
                if command["name"] in ("dht", "dht-restarted"):
                    self.attach(command, self.heap)
        self.artifacts = dht.Artifacts(self.root, {"observation": {"path": "comparison/result.json"}, "artifacts": []})

    def command(self, side, name):
        return next(row for row in self.row["nodes"][side]["commands"] if row["name"] == name)

    def attach(self, command, library):
        name = library["sha256"]
        stored = retain(self.run / STORE, name, library["path"].encode())
        image = command["ready_images"]
        artifact = stored | {"path": STORE + "/" + name}
        image["loaded_files"][artifact["path"]] = artifact["sha256"]
        image["mapped_files"].append({"mapped_path": library["path"], "artifact": artifact,
                                      "device": [1, 42], "inode": int(name[:8], 16)})

    def retain_records(self):
        row = dht.run_records(self.report, self.slot)
        self.artifacts.by_path = dht.retained_records(self.artifacts, self.report, row, self.slot)

    def runtime(self):
        return dht.runtime_processes(self.artifacts, self.report, self.row, self.staged)

    def test_project_binds_both_nodes_and_only_runtime_c_libraries(self):
        self.retain_records()
        originals = {role: ref(f"/upstream/{role}") for role in common.C_TARGETS}
        rust = {"compiler": ref("/logs/rustc"), "host": {"system": "Linux", "machine": "x86_64"},
                "actors": {"rust_service": {"argv": ["cargo", "build", "rust_service"]}}}
        with (patch.object(dht, "reference_build", side_effect=lambda *_: ([], originals, {}, "test")),
              patch.object(dht, "rust_build_inputs", return_value=[])):
            projections = [dht.project(self.artifacts, {}, self.report, self.reference, rust, dht.PeerSlot(direction))
                           for direction in dht.PEER_DIRECTIONS]
        first, second = projections
        self.assertEqual(first, second)
        self.assertEqual({row["role"] for row in first.processes},
                         {"c-statistics", "c-pils", "c-dht", "c-dht-restarted",
                          "rust-pils", "rust-dht", "rust-dht-restarted"})
        self.assertEqual(len(first.binaries), len(common.C_TARGETS) * 2 + len(common.RUST_TARGETS))
        self.assertEqual(set(item["path"] for item in first.inputs),
                         {self.staged[item["path"]]["path"] for item in (self.heap, self.util)})

    def test_rejects_alternate_c_cache_or_c_mapping_in_rust(self):
        self.attach(self.command("c", "dht-restarted"), self.sqlite)
        self.retain_records()
        with self.assertRaisesRegex(ValueError, "cache plugin: heap"):
            self.runtime()
        image = self.command("c", "dht-restarted")["ready_images"]
        sqlite_image = image["mapped_files"].pop()
        del image["loaded_files"][sqlite_image["artifact"]["path"]]
        self.attach(self.command("rust", "dht"), self.util)
        self.retain_records()
        with self.assertRaisesRegex(ValueError, "unbound C image: rust_service"):
            self.runtime()

    def test_rejects_missing_stderr_even_if_stdout_proves_transfer(self):
        self.retain_records()
        command = self.command("c", "dht-restarted")
        (self.run / dht.DHT_PEERS / "c" / command["stderr"]).unlink()
        with self.assertRaisesRegex(ValueError, "missing evidence artifact"):
            self.runtime()

    def test_rejects_missing_daemon_retirement(self):
        checks = self.row["nodes"]["rust"]["checks"]
        checks[:] = [check for check in checks if check["name"] != "dht-restarted-socket-removed"]
        self.retain_records()
        with self.assertRaisesRegex(ValueError, "did not retire cleanly: rust-dht-restarted"):
            self.runtime()


if __name__ == "__main__":
    unittest.main()
