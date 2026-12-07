"""Check the handoff from daemon comparisons to the shared release checker."""

from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_evidence as ci
import release as gate


class ReleaseEvidence(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.output = self.root / "results"
        self.slot = ci.PUBLICATIONS["arm"].slot(ci.C_TO_RUST)

    def record(self, **overrides):
        receipt = {"schema": gate.GIT_RECEIPT_SCHEMA, "requirement": self.slot.case,
                   "profile": self.slot.profile, "adapter": self.slot.adapter, "direction": self.slot.direction}
        command = [sys.executable, "-B", "-c",
                   "import pathlib,sys; pathlib.Path(sys.argv[-1]).write_text(sys.argv[1])",
                   json.dumps(receipt | overrides)]
        ci.record_result(command, self.output, self.slot, "pinned", evidence_root=self.root)

    def test_result_is_one_receipt_for_the_requested_slot(self):
        self.record()
        result, = gate.local_results(self.output, reference_source_checked=True)
        self.assertEqual(result.root, self.root)
        (path, raw), = result.read_records(None)
        self.assertEqual(json.loads(raw)["adapter"], self.slot.adapter)
        self.assertEqual({file.name for file in self.output.iterdir()}, {path.name, gate.LOCAL_INPUT_ROOT})
        with self.assertRaisesRegex(ValueError, "duplicate comparison result"):
            self.record()

    def test_wrong_slot_or_origin_never_gets_recorded(self):
        for fields in ({"direction": "Rust-to-C"}, {"adapter": "other-adapter"},
                       {"schema": gate.PUBLISHED_RECEIPT_SCHEMA}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "wrong result"):
                self.record(**fields)
        self.assertFalse(self.output.exists())

    def test_each_registered_comparison_has_reviewed_slots(self):
        env = dict(os.environ)
        env.pop("GNUNET_REFERENCE_SOURCE", None)
        result = subprocess.run([sys.executable, "-B", ci.GATE], env=env,
                                capture_output=True, check=True)
        slots = {(row["case"], row["profile"], row["adapter"], row["direction"], "published_release" in row)
                 for row in json.loads(result.stdout)["pending_evidence_slots"]}
        self.assertEqual({publication.build for publication in ci.PUBLICATIONS.values()},
                         set(ci.REVIEWED_BUILDS.values()))
        for name, publication in ci.PUBLICATIONS.items():
            for direction in publication.directions:
                with self.subTest(name=name, direction=direction.name):
                    key = (publication.case, publication.profile, publication.adapter, direction.name)
                    self.assertIn((*key, False), slots)
                    self.assertIn((*key, True), slots)

    def test_comparison_failure_does_not_skip_other_origins_or_directions(self):
        comparisons = self.root / "comparisons"
        reference = self.root / "reference"
        args = SimpleNamespace(comparisons=comparisons, build_logs=comparisons / "builds", output=self.output,
                               reference_root=reference, profile=["arm_activation"],
                               statistics_build=self.root / "service.json",
                               statistics_client_build=self.root / "client.json")
        for origin in ("pinned", "published"):
            result = comparisons / "arm_activation" / origin / "result.json"
            result.parent.mkdir(parents=True)
            result.touch()
        calls = []

        def record(command, output, slot, origin, *, evidence_root):
            calls.append((origin, slot.direction))
            self.assertEqual(output, self.output)
            self.assertEqual(evidence_root, self.root)
            expected = args.statistics_build if slot.direction == "C-to-Rust" else args.statistics_client_build
            self.assertIn(expected, command)
            self.assertEqual("--reference-source" in command, origin == "pinned")
            if calls == [("pinned", "C-to-Rust")]:
                raise subprocess.CalledProcessError(1, command)

        with patch.object(ci, "record_result", side_effect=record), patch("sys.stderr"):
            self.assertEqual(ci.record_daemon_results(args, {"pinned": reference, "published": None}), 1)
        self.assertCountEqual(calls, [(origin, direction) for origin in ("pinned", "published")
                                      for direction in ("C-to-Rust", "Rust-to-C")])

    def test_missing_shared_result_does_not_discard_other_origin(self):
        comparisons = self.root / "comparisons"
        reference = self.root / "reference"
        result = comparisons / "peer_tcp" / "published" / "result.json"
        result.parent.mkdir(parents=True)
        result.touch()
        args = SimpleNamespace(comparisons=comparisons, build_logs=comparisons / "builds", output=self.output,
                               reference_root=reference, profile=["peer_tcp_ipv4", "peer_tcp_ipv6"])

        with patch.object(ci, "record_result") as record, patch("sys.stderr", new_callable=StringIO) as errors:
            self.assertEqual(ci.record_daemon_results(args, {"pinned": reference, "published": None}), 1)
        self.assertEqual(errors.getvalue().count("missing comparison result"), 1)
        self.assertCountEqual([(call.args[2], call.args[3]) for call in record.call_args_list],
                              [(ci.PUBLICATIONS[profile].slot(direction), "published")
                               for profile in args.profile for direction in ci.BOTH])


if __name__ == "__main__":
    unittest.main()
