"""Reject altered DATASTORE backups and restarts of a different database."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import release
import datastore_evidence as datastore
from reviewed_slot import ReviewedSlot


class DatastoreEvidence(unittest.TestCase):
    def test_backups_must_match_even_with_consistent_artifact_digests(self):
        direction = "C-to-Rust"
        for modified in (None, "dump-after-restart.backup"):
            with self.subTest(modified=modified), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / direction).mkdir()
                files = {}
                for name, expected in datastore.BACKUPS.items():
                    raw = expected + b"\x00" if modified == name else expected
                    (root / direction / name).write_bytes(raw)
                    files[name] = {"path": name, "sha256": datastore.sha(raw)}
                artifacts = datastore.Artifacts(root, {
                    "observation": {"path": "result.json"},
                    "artifacts": [datastore.direction_ref(direction, ref) for ref in files.values()],
                })
                row = {"fixture": files[datastore.INSERT.filename]}
                checks = {step.name + "-exact-backup": {"observation": files[step.filename]}
                          for step in datastore.DUMPS}
                if modified is None:
                    datastore.check_backups(artifacts, direction, row, checks)
                else:
                    with self.assertRaisesRegex(ValueError, "DATASTORE backup bytes differ"):
                        datastore.check_backups(artifacts, direction, row, checks)

    def test_different_sqlite_inode_is_not_recovery(self):
        db = Path("/tmp/gn-datastore-witness/rust/records.db")
        before = {"path": str(db), "device": [8, 0], "inode": 153, "header": datastore.SQLITE_MAGIC.hex()}
        checks = {"configured-database-is-sqlite": {"observation": before},
                  "restarted-original-sqlite-database": {"observation": before.copy()}}
        datastore.check_database(checks, db)
        checks["restarted-original-sqlite-database"]["observation"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "different SQLite file"):
            datastore.check_database(checks, db)

    def test_pinned_support_loads_in_the_gate_sandbox(self):
        slot = ReviewedSlot.load(datastore.CASE, datastore.PROFILE, datastore.ADAPTER, "Rust-to-C")
        for observed in datastore.SERVICE_ROLES.values():
            self.assertLessEqual(set(slot.profile["required_components"]), observed.keys())
        pinned = release.read_adapter(slot.adapter)
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "--help"], check=True,
                                input=release.adapter_stdin(pinned), capture_output=True, timeout=10)
        self.assertIn(b"--receipt", result.stdout)


if __name__ == "__main__":
    unittest.main()
