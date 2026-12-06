"""Check NixOS receipt generation and offline replay without running Nix."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from qualification import (
    ARTIFACT, LOG, RECEIPT, REQUIRED, WITNESS, canonical, pins, record, replay, summary_digests,
)


REVISION = "a" * 40
PACKAGE = "/nix/store/" + "1" * 32 + "-gnunet-rs-0.1.0"
RESULT = "/nix/store/" + "2" * 32 + "-vm-test-run-gnunet-rs"
STATUS = "statistics (binary='gnunet-service-statistics', status={})"


class NativeVmEvidence(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.checkout = self.enterContext(patch("qualification.clean_checkout", return_value=REVISION))
        self.digests = {}
        for system in REQUIRED:
            self.directory(system).mkdir()
            self.seed_log(system)
            self.record(system)

    def directory(self, system):
        return self.root / (ARTIFACT + system)

    def seed_log(self, system, changes=None, *, revision=REVISION, footer=RESULT):
        ready = f"READY {'b' * 64} tcp=none udp=none"
        arm = {"before_trigger": STATUS.format("stopped"), "after_trigger": STATUS.format("started"), "value": "42"}
        witness = {"machine": REQUIRED[system], "package": PACKAGE, "lifecycle": [ready, "STOPPED"] * 2,
                   "processes": [101, 202], "arm": [arm, arm]}
        witness.update(changes or {})
        header = "\n".join(f"{key}={value}" for key, value in {"source": revision, **pins()}.items())
        log = f"{header}\nnix (Nix) 2.32.0\n" + ("VM probe progress\n" if changes is None else "")
        log += WITNESS.decode("ascii") + json.dumps(witness) + "\n" + footer + "\n"
        (self.directory(system) / LOG).write_text(log)

    def record(self, system):
        with (patch("qualification.platform.system", return_value="Linux"),
              patch("qualification.platform.machine", return_value=REQUIRED[system]),
              patch("qualification.local_nar_hash", side_effect={
                  RESULT: "sha256:" + "3" * 52, PACKAGE: "sha256:" + "4" * 52,
              }.__getitem__)):
            self.digests[system] = record(self.directory(system), system)

    def test_both_architectures_bind_the_actual_log_and_store_paths(self):
        with patch("qualification.local_nar_hash", side_effect=AssertionError("Replay tried to run Nix")):
            checked = replay(self.root, REVISION, self.digests)
        self.assertEqual(checked.keys(), REQUIRED.keys())
        x86 = checked["x86_64-linux"]
        raw = (self.directory("x86_64-linux") / LOG).read_bytes()
        self.assertEqual(x86["log"], {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        self.assertEqual(x86["vm"]["path"], RESULT)
        self.assertEqual(x86["package"]["path"], PACKAGE)

    def test_rejects_tampered_logs_even_with_valid_guest_observations(self):
        system = "x86_64-linux"
        path = self.directory(system) / LOG
        path.write_bytes(path.read_bytes().replace(b"VM probe progress", b"Changed log line"))
        with self.assertRaisesRegex(ValueError, "retained VM evidence"):
            replay(self.root, REVISION, self.digests)
        with self.assertRaisesRegex(ValueError, "original CI summary SHA-256"):
            replay(self.root, REVISION, {**self.digests, system: "1" * 64})

    def test_incomplete_or_inconsistent_restart_cannot_be_recorded(self):
        system = "aarch64-linux"
        cases = (
            ({"machine": "x86_64"}, "complete guest observation"),
            ({"processes": [101, 101]}, "distinct retired"),
            ({"lifecycle": ["STOPPED"]}, "original peer identity"),
            ({"arm": []}, "retain its value"),
        )
        for changes, error in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, error):
                self.seed_log(system, changes)
                self.record(system)
        self.seed_log(system, footer="build failed")
        with self.assertRaisesRegex(ValueError, "Nix build result"):
            self.record(system)

    def test_candidate_and_both_original_ci_receipts_are_required(self):
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            replay(self.root, "b" * 40, self.digests)
        with self.assertRaisesRegex(ValueError, "Missing NixOS CI summary.*aarch64-linux"):
            summary_digests([f"x86_64-linux={self.digests['x86_64-linux']}"])
        duplicates = [f"x86_64-linux={self.digests['x86_64-linux']}"] * 2
        with self.assertRaisesRegex(ValueError, "one original CI summary"):
            summary_digests(duplicates)
        system = "x86_64-linux"
        self.seed_log(system, revision="b" * 40)
        with self.assertRaisesRegex(ValueError, "candidate source"):
            self.record(system)

    def test_digest_bound_receipt_must_record_the_same_store_output(self):
        system = "x86_64-linux"
        path = self.directory(system) / RECEIPT
        report = json.loads(path.read_bytes())
        report["vm"]["path"] = report["package"]["path"]
        raw = canonical(report)
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, "no original Nix store identity"):
            replay(self.root, REVISION, {**self.digests, system: digest})


if __name__ == "__main__":
    unittest.main()
