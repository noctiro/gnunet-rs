"""Check CORE candidate input binding and bounded probe supervision."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import core_daemons as core
from daemon_compare.processes import Harness


class CargoBinding(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.args = SimpleNamespace(client_build_log=self.root / "client.jsonl", service_build_log=self.root / "service.jsonl",
                                    output=self.root / "capture")
        self.args.output.mkdir()
        self.actors = {role: self.root / role for role in core.RUST_TARGETS}
        for path in self.actors.values():
            path.touch(mode=0o700)

    def write_cargo_messages(self, *, client_finished=True, foreign_client=False):
        for role, (kind, name, manifest) in core.RUST_TARGETS.items():
            if foreign_client and role == "rust_client":
                manifest = "foreign/Cargo.toml"
            rows = [{"reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
                     "manifest_path": str(core.ROOT / manifest), "executable": str(self.actors[role]),
                     "profile": {"test": False}}]
            if role == "rust_service" or client_finished:
                rows.append({"reason": "build-finished", "success": True})
            self.log(role).write_text("\n".join(map(json.dumps, rows)) + "\n")

    def log(self, role):
        return self.args.client_build_log if role == "rust_client" else self.args.service_build_log

    def test_binds_expected_artifacts_and_rechecks_original_and_retained_log(self):
        self.write_cargo_messages()
        report = {}
        digests = core.bind_cargo(self.args, report, self.actors)
        for role, record in report["rust_build"].items():
            retained = self.args.output / record["path"]
            self.assertEqual(retained.read_bytes(), self.log(role).read_bytes())
            self.assertEqual(digests[retained], digests[self.log(role)])
        self.assertEqual(set(report["rust_build"]), set(self.actors))
        self.assertEqual(len(digests), 4)
        core.verify_digests(digests)
        retained.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "input changed"):
            core.verify_digests(digests)

    def test_rejects_wrong_actor_foreign_example_and_unfinished_build(self):
        self.write_cargo_messages()
        with self.assertRaisesRegex(ValueError, "rust_client differs"):
            core.bind_cargo(self.args, {}, self.actors | {"rust_client": self.actors["rust_service"]})
        self.write_cargo_messages(foreign_client=True)
        with self.assertRaisesRegex(ValueError, "expected one Cargo example artifact"):
            core.bind_cargo(self.args, {}, self.actors)
        self.write_cargo_messages(client_finished=False)
        with self.assertRaisesRegex(ValueError, "single successful terminal"):
            core.bind_cargo(self.args, {}, self.actors)

    def test_successful_other_build_cannot_mask_a_failed_actor(self):
        self.write_cargo_messages()
        failed = self.args.client_build_log.read_bytes().replace(b'"success": true', b'"success": false')
        for log in (failed, failed + self.args.service_build_log.read_bytes()):
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "single successful terminal"):
                self.args.client_build_log.write_bytes(log)
                core.bind_cargo(self.args, {}, self.actors)


class ProbeCapture(unittest.TestCase):
    def test_keeps_owned_child_live_for_both_captures_and_allows_normal_exit(self):
        child = """import sys
with open(sys.argv[1], 'rb') as gate:
    print('READY peer', flush=True)
    if gate.read(1) != b'S':
        sys.exit(1)
    print('SELF peer\\nSNAPSHOT_END', flush=True)
    if gate.read(1) != b'Q':
        sys.exit(2)
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = {}
            phases = []

            def observe(owned, phase):
                self.assertIsNone(owned["process"].poll())
                phases.append((phase, owned["out_path"].read_bytes()))

            with Harness(root, os.environ, report=report) as harness, \
                    patch.object(harness, "capture_images", side_effect=observe):
                self.assertTrue(core.capture_client(harness, root, [sys.executable, "-c", child], b"peer", os.environ))
            self.assertEqual(phases, [("ready_images", b"READY peer\n"),
                                      ("pre_stop_images", b"READY peer\nSELF peer\nSNAPSHOT_END\n")])
            self.assertEqual(report["commands"][0]["exit_code"], 0)
            self.assertEqual(report["cleanup_errors"], [])

    def test_bad_checkpoint_closes_pipe_and_reaps_child(self):
        child = """import sys
with open(sys.argv[1], 'rb') as gate:
    print('READY another-peer', flush=True)
    sys.exit(3 if not gate.read(1) else 4)
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = {}
            with self.assertRaisesRegex(ValueError, "unexpected CORE probe checkpoint"), \
                    Harness(root, os.environ, report=report) as harness:
                core.capture_client(harness, root, [sys.executable, "-c", child], b"peer", os.environ)
            self.assertIsInstance(report["commands"][0]["exit_code"], int)
            self.assertFalse(report["commands"][0].get("forced_cleanup", False))

    def test_mapped_c_libraries_must_come_from_the_bound_reference_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            prefix = output / "reference"
            roles = {"statistics": "c_statistics", "pils": "c_pils", "core": "rust_service", "core-client": "c_client"}
            commands, participants, libraries = [], {}, {}

            def retained(name, value):
                target = output / name
                target.write_bytes(value)
                return core.artifact(target, output)

            for role, participant in roles.items():
                binary = retained(role + ".bin", role.encode())
                execution = str(prefix / role)
                participants[participant] = {"path": execution, "sha256": binary["sha256"]}
                phase = {"binary": binary, "loaded_files": {},
                         "mapped_files": [{"mapped_path": execution, "artifact": binary}]}
                if role == "core-client":
                    for _, stem in (core.CORE_LIBRARY, core.UTIL_LIBRARY):
                        path = prefix / "lib" / (stem + ".so.1")
                        library = retained(path.name, path.name.encode())
                        libraries[path] = library["sha256"]
                        phase["loaded_files"][library["path"]] = library["sha256"]
                        phase["mapped_files"].append({"mapped_path": str(path), "artifact": library})
                commands.append({"name": role, "argv": [execution], "ready_images": phase, "pre_stop_images": phase})
            commands.append({"name": "pils-identity"})
            report = {"commands": commands}
            reference = SimpleNamespace(receipt={"prefix": str(prefix)}, digests=libraries)
            core.require_images(output, report, participants, reference, True)
            self.assertEqual(report["linux_image_capture"]["matched"], roles)
            libraries.clear()
            with self.assertRaisesRegex(ValueError, "unbound GNUnet library"):
                core.require_images(output, report, participants, reference, True)


if __name__ == "__main__":
    unittest.main()
