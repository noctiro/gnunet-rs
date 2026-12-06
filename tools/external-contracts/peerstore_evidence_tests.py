"""Reject substituted PEERSTORE results, epochs, binary mappings and compile inputs."""

import json
from pathlib import PurePosixPath
import subprocess
import sys
import unittest

import release
import peerstore_evidence as peerstore
from peerstore_build import SQLITE_PLUGIN, check_cargo, check_libraries
from reviewed_slot import ReviewedSlot


class PeerstoreEvidence(unittest.TestCase):
    def test_observed_replacement_is_from_restarted_service(self):
        name, pid = "read-after-restart", 2420
        checks = {name + "-original-service-alive": {"observation": {"pid": pid}}}
        output = peerstore.CLIENTS[name][1]
        peerstore.check_client({}, name, checks, output, pid)
        with self.assertRaisesRegex(ValueError, "different bytes"):
            peerstore.check_client({}, name, checks, b"READ records=0 matched=no end=yes\n", pid)
        with self.assertRaisesRegex(ValueError, "wrong service epoch"):
            peerstore.check_client({}, name, checks, output, 2414)
        with self.assertRaisesRegex(ValueError, "claims live images"):
            peerstore.check_client({"ready_images": {}}, name, checks, output, pid)

    def test_restart_requires_original_database_inode(self):
        db = PurePosixPath("/tmp/gn-peerstore-fixture/rust/peerstore.db")
        original = {"path": str(db), "device": [8, 0], "inode": 196, "header": peerstore.MAGIC.hex()}
        checks = {"configured-storage-is-sqlite": {"observation": original},
                  "restarted-original-sqlite-database": {"observation": dict(original)}}
        peerstore.check_database(checks, db)
        checks["restarted-original-sqlite-database"]["observation"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "different SQLite file"):
            peerstore.check_database(checks, db)

    def test_only_official_service_maps_official_plugin(self):
        filenames = (*[f"libgnunet{name}.so.0.0.0" for name in ("util", "peerstore", "hello", "sq")], SQLITE_PLUGIN)
        staged = {f"/stage/lib/{name}": {"path": f"/build/{name}", "sha256": str(i) * 64}
                  for i, name in enumerate(filenames)}
        mappings = [{"mapped_path": path, "artifact": {"sha256": ref["sha256"]}} for path, ref in staged.items()]
        self.assertEqual(check_libraries(mappings, staged, "c_service"), staged)
        with self.assertRaisesRegex(ValueError, "unbound official C library"):
            check_libraries(mappings, staged, "rust_service")
        with self.assertRaisesRegex(ValueError, "did not map"):
            check_libraries(mappings[:-1], staged, "c_service")
        mappings[-1]["mapped_path"] = "/other/alternate.so"
        with self.assertRaisesRegex(ValueError, "unbound official C library"):
            check_libraries(mappings, staged, "c_service")

    def test_cargo_binds_example_executable_and_inputs(self):
        workspace = PurePosixPath("/checkout")
        program = "peerstore-client"
        manifest = "adapters/peerstore-client-std/Cargo.toml"
        source = "adapters/peerstore-client-std/examples/peerstore-client.rs"
        actor = {"path": "/target/debug/examples/peerstore-client"}
        row = {"reason": "compiler-artifact", "executable": actor["path"], "profile": {"test": False},
               "manifest_path": str(workspace / manifest),
               "target": {"name": program, "kind": ["example"], "src_path": str(workspace / source)}}

        def log(*rows):
            terminal = {"reason": "build-finished", "success": True}
            return "\n".join(json.dumps(item) for item in (*rows, terminal)).encode()

        check_cargo(log(row), actor, "rust_client", workspace, {manifest, source})
        with self.assertRaisesRegex(ValueError, "unbound local PEERSTORE"):
            check_cargo(log(row), actor, "rust_client", workspace, {manifest})
        with self.assertRaisesRegex(ValueError, "wrong native PEERSTORE Cargo output"):
            check_cargo(log(row), dict(actor, path="/target/debug/gnunet-service-peerstore"),
                        "rust_client", workspace, {manifest, source})
        with self.assertRaisesRegex(ValueError, "did not isolate"):
            check_cargo(log(row, row), actor, "rust_client", workspace, {manifest, source})

    def test_catalog_requires_exact_daemon_roles_and_support_loads_in_sandbox(self):
        slot = ReviewedSlot.load(peerstore.CASE, peerstore.PROFILE, peerstore.ADAPTER, "Rust-to-C")
        self.assertEqual(set(slot.profile["required_components"]), set(peerstore.SERVICES))
        sources = slot.implementation_inputs()
        self.assertIn("adapters/peerstore-client-std/examples/peerstore-client.rs", sources)
        self.assertIn("apps/gnunet-service-peerstore/src/main.rs", sources)
        pinned = release.read_adapter(slot.adapter)
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "--help"], check=True,
                                input=release.adapter_stdin(pinned), capture_output=True, timeout=10)
        self.assertIn(b"--receipt", result.stdout)


if __name__ == "__main__":
    unittest.main()
