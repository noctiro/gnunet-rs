"""Verify allocation reports without running a profiler or benchmark."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import dhat


class ProfileTests(unittest.TestCase):
    actor = [Path("/bin/scan"), "/fixture with spaces/scan", "-"]
    pid = 42

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.export = Path(scratch.name) / "dhat.json"
        self.profile = {"dhatFileVersion": 2, "mode": "heap", "cmd": "/bin/scan /fixture with spaces/scan -",
                        "pid": self.pid, "pps": [
                            {"tb": 200, "tbk": 10, "mb": 140, "mbk": 5, "gb": 110, "gbk": 5, "eb": 0, "ebk": 0},
                            {"tb": 100, "tbk": 20, "mb": 70, "mbk": 14, "gb": 30, "gbk": 6, "eb": 60, "ebk": 12},
                        ]}

    def read(self):
        self.export.write_text(json.dumps(self.profile), encoding="utf-8")
        return dhat.read_profile(self.export, argv=self.actor, pid=self.pid)

    def test_peak_uses_one_global_snapshot_and_retains_separate_exit_usage(self):
        observed = self.read()
        self.assertEqual(observed, {"allocated_bytes": 300, "allocation_count": 30, "peak_live_bytes": 140,
                                    "live_blocks_at_peak": 11, "live_bytes_at_exit": 60, "live_blocks_at_exit": 12})

    def test_rejects_another_mode_actor_or_process(self):
        for key, value in (("dhatFileVersion", 3), ("mode", "copy"), ("cmd", "other --fixture"), ("pid", 43)):
            with self.subTest(key=key), patch.dict(self.profile, {key: value}):
                with self.assertRaises(ValueError):
                    self.read()

    def test_rejects_invalid_counts_and_bounded_export_violation(self):
        for values in ({"tb": True}, {"tbk": -1}, {"gb": 201}, {"eb": 180}, {"ebk": 11}):
            with self.subTest(values=values), patch.dict(self.profile["pps"][0], values):
                with self.assertRaises(ValueError):
                    self.read()
        with patch.object(dhat, "MAX_EXPORT_BYTES", 64), self.assertRaisesRegex(ValueError, "size limit"):
            self.read()

    def test_owned_actor_may_have_a_contract_specific_success_status(self):
        profiler = dhat.Profiler("/usr/bin/env", Path("/usr/bin/valgrind"), self.export.parent, "3.25.1")
        process = Mock(pid=self.pid, poll=Mock(return_value=1))
        export = self.export.with_name(f"communicator-{self.pid}.json")
        export.write_text(json.dumps(self.profile), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "successful process exit"):
            profiler.collect("communicator", self.actor, process)
        self.assertEqual(profiler.collect("communicator", self.actor, process, expected=1)["raw_json"], export.name)

    def test_group_never_adds_independent_process_peaks(self):
        first = self.read()
        second = {**first, "peak_live_bytes": 175}
        self.assertEqual(dhat.group_totals({"first": first, "second": second}),
                         {"allocated_bytes": 600, "allocation_count": 60, "largest_actor_peak_live_bytes": 175})

if __name__ == "__main__":
    unittest.main()
