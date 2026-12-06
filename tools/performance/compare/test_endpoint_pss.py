"""Verify Linux endpoint PSS with synthetic procfs observations."""

from subprocess import Popen
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import native_resources as native
from test_resources import observation


def stat(start=37):
    fields = [b"0"] * 22
    fields[0], fields[19] = b"S", str(start).encode("ascii")
    return b"42 (fixture child)) " + b" ".join(fields)


class EndpointPssTests(unittest.TestCase):
    def setUp(self):
        self.process = Mock(spec=Popen, pid=42, returncode=None)
        self.endpoint = observation(1, platform="linux", source="linux-proc-stat-status-v1",
                                    process_start_marker_unit="linux-starttime-clock-ticks")

    def sample(self, *reads, platform="linux"):
        with patch.object(native, "sys", SimpleNamespace(platform=platform)):
            with patch.object(native, "_read", side_effect=reads) as read:
                value = native.sample_pss(self.process, self.endpoint)
                return value, [args[0] for args, _ in read.call_args_list]

    def test_only_pss_is_read_and_scaled_for_matching_identity(self):
        value, paths = self.sample(stat(), b"Rss: 193 kB\nPss: 85 kB\nPss_Dirty: 25 kB\n", stat())
        self.assertEqual(value, 85 * 1024)
        self.assertEqual(paths, ["/proc/42/stat", "/proc/42/smaps_rollup", "/proc/42/stat"])

    def test_discard_values_if_identity_changes_before_or_after_read(self):
        value, paths = self.sample(stat(38))
        self.assertEqual(value.code, "endpoint-identity-changed")
        self.assertEqual(paths, ["/proc/42/stat"])
        value, paths = self.sample(stat(), b"Pss: 85 kB\n", stat(38))
        self.assertEqual(value.code, "endpoint-identity-changed")
        self.assertEqual(paths[-1], "/proc/42/stat")

    def test_missing_permissions_and_invalid_values_are_explicit(self):
        cases = (
            (PermissionError(), "permission-denied"),
            (FileNotFoundError(), "proc-entry-unavailable"),
            (b"Rss: 123 kB\n", "kernel-field-unavailable"),
            (b"Pss: 123 B\n", "invalid-source"),
            (b"Pss: 0 kB\nPss: 100 kB\n", "invalid-source"),
        )
        for content, code in cases:
            with self.subTest(code=code):
                value, _ = self.sample(stat(), content, stat())
                self.assertEqual(value.code, code)

    def test_platform_and_original_owner_gate_precede_proc_access(self):
        value, paths = self.sample(platform="darwin")
        self.assertEqual(value.code, "unsupported-platform")
        self.assertEqual(paths, [])
        self.process.returncode = 0
        value, paths = self.sample()
        self.assertEqual(value.code, "already-reaped-or-observed-exited")
        self.assertEqual(paths, [])


if __name__ == "__main__":
    unittest.main()
