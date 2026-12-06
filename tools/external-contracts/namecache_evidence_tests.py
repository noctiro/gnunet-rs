"""Reject substituted NAMECACHE output, storage and process evidence."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import namecache_evidence as evidence


class NamecacheEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.direction = "C-to-Rust"
        self.runtime = Path("/tmp/gn-namecache-test")
        self.output = Path("/results") / self.direction
        self.participants = {
            "c_client": self.participant("/results/" + evidence.PROBE, "a"),
            "c_service": self.participant("/stage/bin/gnunet-service-namecache", "b"),
            "rust_client": self.participant("/target/debug/examples/namecache-client", "c"),
            "rust_service": self.participant("/target/debug/gnunet-service-namecache", "d"),
        }
        self.artifacts = evidence.Artifacts(self.root, {"observation": {"path": "run/result.json"}, "artifacts": []})
        self.database = {
            "path": str(evidence.database_file(self.runtime)),
            "header": evidence.MAGIC.hex(),
            "device": [8, 0],
            "inode": 42,
        }
        self.config = self.write(evidence.CONFIG, evidence.configuration(self.runtime).encode())
        blocks = [self.write(evidence.FIRST, b"first"), self.write(evidence.REPLACEMENT, b"replacement")]
        self.checks = {name: {"name": name, "passed": True} for name in evidence.expected_checks(self.direction)}
        self.observe("configured-storage-is-sqlite", self.database)
        for _, identity in evidence.RESTART_CHECKS:
            self.observe(identity, self.database.copy())
        commands, epoch = [], None
        for index, actor in enumerate(evidence.actor_plan(self.direction), 1):
            serving = actor.mode is None
            options = (["-c", str(self.output / evidence.CONFIG), "-L", "ERROR"] if serving else
                       ["-c", str(self.output / evidence.CONFIG), "--"] if actor.role == "c_client" else
                       [str(self.runtime / evidence.SOCKET)])
            args = [] if serving else [actor.mode, *(str(self.output / block) for block in actor.blocks)]
            participant = self.participants[actor.role]
            argv = [participant["path"], *options, *args]
            row = {"name": actor.name, "argv": argv, "pid": index + 1000, "owned_process_group": True,
                   "one_shot": not serving, "diagnostic": False, "exit_code": 0}
            if actor.role != "rust_client":
                row["configuration"] = self.config
            self.observe(actor.name + ("-graceful-exit" if serving else "-exit"), {"actual": 0, "expected": 0})
            if serving:
                epoch = row["pid"]
                self.observe(actor.name + "-owns-listener", {"pid": epoch, "uid": 1000})
                self.observe(actor.name + "-opens-sqlite", {**self.database, "owned_pid": epoch})
                image = {"path": "runtime-images/" + participant["sha256"], "sha256": participant["sha256"]}
                retained = self.artifacts.run_ref(image)
                self.artifacts.by_path[retained["path"]] = retained["sha256"]
                capture = {"argv": argv, "binary": image, "loaded_files": {},
                           "mapped_files": [{"artifact": image, "mapped_path": participant["path"],
                                             "device": [8, 0], "inode": 91}]}
                row.update(stop_signal="SIGTERM", ready_images=capture, pre_stop_images=capture)
            elif actor.verifies_service:
                self.observe(actor.name + "-original-service-alive", {"pid": epoch})
            stdout = b"" if serving else evidence.expected_stdout(actor.role.split("_")[0], actor.mode)
            for channel, raw in (("stdout", stdout), ("stderr", b"")):
                ref = self.write(f"{index:02d}-{actor.name}.{channel}", raw)
                row[channel], row[channel + "_sha256"] = ref["path"], ref["sha256"]
            commands.append(row)
        self.row = {"commands": commands, "checks": list(self.checks.values()), "configuration": self.config,
                    "owned_runtime": str(self.runtime), "owned_uid": 1000, "blocks": blocks,
                    "status": "passed", "cleanup_errors": [], "owned_runtime_removed": True,
                    "linux_image_capture": {
                        "status": "matched", "matched": dict.fromkeys(evidence.SERVICES, "rust_service"),
                        "unobserved_one_shot": [actor["name"] for actor in commands if actor["one_shot"]],
                    }}
        self.report = {
            "schema": 1, "kind": evidence.RUN_KIND, "reference_profile": evidence.REFERENCE_PROFILE,
            "status": "failed", "directions": {self.direction: self.row, "Rust-to-C": {"status": "failed"}},
            "participants": self.participants, "source_revision": "1" * 40,
            "rust_build": dict.fromkeys(evidence.RUST_TARGETS),
            "c_client_build": {"path": evidence.PROBE_BUILD},
        }

    @staticmethod
    def participant(path, digit):
        return {"path": path, "sha256": digit * 64}

    def observe(self, name, value):
        self.checks[name]["observation"] = value

    def write(self, name, raw):
        ref = {"path": name, "sha256": evidence.sha(raw)}
        retained = self.artifacts.run_ref(evidence.direction_ref(self.direction, ref))
        path = self.root / retained["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        self.artifacts.by_path[retained["path"]] = retained["sha256"]
        return ref

    def verify_runtime(self):
        row = evidence.run_records(self.report, self.direction)
        return evidence.require_runtime(self.artifacts, self.report, row, self.direction, {})

    def test_runtime_binds_all_three_epochs_and_the_original_sqlite_file(self):
        processes, _ = self.verify_runtime()
        self.assertEqual(tuple(process["role"] for process in processes), evidence.SERVICES)
        self.checks["after-delete-original-sqlite-database"]["observation"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "different SQLite file"):
            self.verify_runtime()

    def test_storage_witness_must_name_the_current_process(self):
        self.checks["namecache-restarted-opens-sqlite"]["observation"]["owned_pid"] -= 1
        with self.assertRaisesRegex(ValueError, "wrong NAMECACHE SQLite descriptor or service epoch"):
            self.verify_runtime()

    def test_replacement_hit_must_be_observed_by_the_original_process(self):
        self.checks["replacement-hit-original-service-alive"]["observation"]["pid"] += 1
        with self.assertRaisesRegex(ValueError, "wrong service epoch: replacement-hit"):
            self.verify_runtime()

    def test_retained_stdout_requires_exact_bytes_even_with_updated_hash(self):
        command = next(row for row in self.row["commands"] if row["name"] == "durable-miss-verified")
        ref = self.write(command["stdout"], b"PASS rust-namecache-client mode=hit\n")
        command["stdout_sha256"] = ref["sha256"]
        with self.assertRaisesRegex(ValueError, "different bytes: durable-miss-verified"):
            self.verify_runtime()

    def test_c_miss_without_rust_corroboration_is_refused(self):
        self.row["commands"] = [row for row in self.row["commands"] if row["name"] != "initial-miss-verified"]
        with self.assertRaisesRegex(ValueError, "incomplete NAMECACHE actor set"):
            self.verify_runtime()


if __name__ == "__main__":
    unittest.main()
