"""Check owned child exit readiness and wait4 resources."""

import errno
from pathlib import Path
import os
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import command_resources
from fs_publish import Harness


class CommandResourcesTests(unittest.TestCase):
    def test_only_freebsd_can_report_an_unobserved_zero_peak(self):
        usage = SimpleNamespace(ru_utime=.1, ru_stime=.2, ru_maxrss=0)
        for system in ("FreeBSD", "Darwin", "Linux"):
            process = SimpleNamespace(pid=42, returncode=None)
            with (self.subTest(system=system),
                  patch.object(command_resources.os, "uname", return_value=SimpleNamespace(sysname=system)),
                  patch.object(command_resources.os, "wait4", return_value=(42, 0, usage))):
                if system == "FreeBSD":
                    observed = command_resources.wait_resources(process, 0).metrics()
                    self.assertIsNone(observed["peak_resident_bytes"])
                    self.assertEqual(observed["rss_unavailable"], command_resources.FREEBSD_ZERO_RSS)
                else:
                    with self.assertRaisesRegex(ValueError, "positive command peak"):
                        command_resources.wait_resources(process, 0)

    def test_wait4_normalizes_native_units(self):
        for system, expected in (("Darwin", 123), ("Linux", 123 * 1024), ("FreeBSD", 123 * 1024)):
            process = SimpleNamespace(pid=42, returncode=None)
            usage = SimpleNamespace(ru_utime=.1, ru_stime=.2, ru_maxrss=123)
            with (self.subTest(system=system),
                  patch.object(command_resources.os, "uname", return_value=SimpleNamespace(sysname=system)),
                  patch.object(command_resources.os, "wait4", return_value=(42, 7 << 8, usage))):
                observed = command_resources.wait_resources(process, 0)
                self.assertEqual(observed.peak_resident_bytes, expected)
                self.assertAlmostEqual(observed.metrics()["cpu_total_seconds"], .3)
                self.assertEqual(observed.exit_observation, "wait4")
                self.assertEqual(process.returncode, 7)

    def test_pidfd_wait_uses_readiness_and_closes_descriptor(self):
        with (patch.object(command_resources.os, "pidfd_open", create=True, return_value=10) as open_pid,
              patch.object(command_resources.select, "poll", create=True) as poll,
              patch.object(command_resources.os, "close") as close,
              patch.object(command_resources, "_remaining", return_value=.125)):
            poll.return_value.poll.return_value = [(10, command_resources.select.POLLIN)]
            self.assertTrue(command_resources._pidfd_wait(42, 100))
            open_pid.assert_called_once_with(42)
            poll.return_value.register.assert_called_once_with(10, command_resources.select.POLLIN)
            poll.return_value.poll.assert_called_once_with(125)
            close.assert_called_once_with(10)

    def test_registration_race_leaves_wait_status_for_resource_collection(self):
        process = SimpleNamespace(pid=42, returncode=None)
        usage = SimpleNamespace(ru_utime=.1, ru_stime=.2, ru_maxrss=123)
        with (patch.object(command_resources.os, "uname", return_value=SimpleNamespace(sysname="Darwin")),
              patch.object(command_resources.select, "kqueue", create=True),
              patch.object(command_resources, "_kqueue_wait", side_effect=ProcessLookupError(errno.ESRCH, "exited")),
              patch.object(command_resources.os, "wait4", side_effect=[(0, 0, usage), (42, 0, usage)]) as wait):
            observation = command_resources.wait_resources(process, time.monotonic() + 1)
            self.assertEqual(observation.exit_observation, "wait4")
            self.assertEqual(process.returncode, 0)
            self.assertEqual(wait.call_count, 2)

    def test_unavailable_notification_falls_back_to_bounded_wait4_polling(self):
        process = SimpleNamespace(pid=42, returncode=None)
        usage = SimpleNamespace(ru_utime=.1, ru_stime=.2, ru_maxrss=123)
        with (patch.object(command_resources.os, "uname", return_value=SimpleNamespace(sysname="Linux")),
              patch.object(command_resources.os, "pidfd_open", create=True,
                           side_effect=PermissionError(errno.EPERM, "blocked")),
              patch.object(command_resources.os, "wait4",
                           side_effect=[(0, 0, usage), (0, 0, usage), (42, 0, usage)]),
              patch.object(command_resources.time, "sleep") as sleep):
            observation = command_resources.wait_resources(process, time.monotonic() + 1)
            self.assertEqual(observation.exit_observation, "poll-wait4")
            self.assertEqual(process.returncode, 0)
            sleep.assert_called_once_with(.001)

    @unittest.skipUnless(hasattr(os, "wait4"), "requires wait4")
    def test_harness_preserves_observed_exit_code_and_logs(self):
        observations = []
        with tempfile.TemporaryDirectory() as tmp, Harness(Path(tmp), os.environ.copy()) as harness:
            logs = harness.command_logs("fixture", [sys.executable, "-c", "print('done'); raise SystemExit(7)"],
                                        expected=7, while_running=lambda *args: observations.append(
                                            command_resources.wait_resources(*args)))
            self.assertEqual(logs.stdout.read_bytes(), b"done\n")
            self.assertEqual(harness.commands[0]["exit_code"], 7)
            if observations[0].peak_resident_bytes is None:
                self.assertEqual(os.uname().sysname, "FreeBSD")
            else:
                self.assertGreater(observations[0].peak_resident_bytes, 0)

    @unittest.skipUnless(hasattr(os, "wait4"), "requires wait4")
    def test_harness_reaps_live_child_at_resource_observation_timeout(self):
        with tempfile.TemporaryDirectory() as tmp, Harness(Path(tmp), os.environ.copy()) as harness:
            with self.assertRaisesRegex(ValueError, "fixture-exit"):
                harness.command_logs("fixture", [sys.executable, "-c", "import time; time.sleep(10)"],
                                     timeout=.05, while_running=command_resources.wait_resources)
            self.assertTrue(harness.commands[0]["timed_out"])
            self.assertEqual(harness.commands[0]["exit_code"], -9)
