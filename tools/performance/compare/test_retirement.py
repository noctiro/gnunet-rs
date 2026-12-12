"""Exercise the narrow upstream shutdown boundary with real harness checks."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from daemon_compare.peerstore_contract import MONITOR_BLOCKER, MONITOR_EXIT, MONITOR_REVISION
from daemon_compare.processes import Harness
from retirement import Retirement


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.stderr = Path(self.enterContext(TemporaryDirectory())) / "peerstore.stderr"
        self.stderr.touch()
        self.reference = SimpleNamespace(receipt={"kind": "unmodified-official-c-reference-build"}, upstream={
            "tag": "v0.29.1", "revision": MONITOR_REVISION, "tracked_sources_clean": True})
        self.reference.executables = {"peerstore": Path("/ref/peerstore")}
        self.actor = {"row": {"name": "sender-peerstore", "argv": ["/ref/peerstore", "-c", "peer.conf"]},
                      "process": Mock(poll=Mock(return_value=None)), "err_path": self.stderr}
        self.harness = Harness(Path("out"), {})
        self.harness.finish = Mock(return_value=MONITOR_EXIT)

    def test_only_the_owned_reference_actor_can_be_blocked_during_shutdown(self):
        shutdown = Retirement(self.harness, self.reference, [self.actor])
        shutdown.finish(self.actor)
        self.assertEqual(shutdown.blocked, ["sender-peerstore"])
        self.assertEqual(self.actor["row"]["blocker"], MONITOR_BLOCKER)
        other = {"row": {"name": "sender-peerstore"}}
        shutdown.finish(other)
        self.harness.finish.assert_called_with(other, expected=0, require_stop=True, timeout=10)

    def test_unpinned_source_keeps_normal_exit_checks(self):
        self.reference.upstream["tracked_sources_clean"] = False
        shutdown = Retirement(self.harness, self.reference, [self.actor])
        shutdown.finish(self.actor)
        self.harness.finish.assert_called_with(self.actor, expected=0, require_stop=True, timeout=10)
        self.assertFalse(shutdown.blocked)

    def test_role_name_alone_does_not_identify_the_reference_service(self):
        self.actor["row"]["argv"][0] = "/other/peerstore"
        with self.assertRaisesRegex(ValueError, "reference-peerstore"):
            Retirement(self.harness, self.reference, [self.actor])

    def test_profiled_reference_requires_a_requested_stop_for_success(self):
        self.actor["row"]["argv"][:0] = ["valgrind", "--tool=dhat"]
        shutdown = Retirement(self.harness, self.reference, [self.actor])
        self.actor["row"]["stop_signal"] = "SIGTERM"
        self.harness.finish.return_value = 0
        shutdown.finish(self.actor)
        self.assertFalse(shutdown.blocked)

    def test_a_separate_error_or_another_top_frame_is_not_the_monitor_blocker(self):
        shutdown = Retirement(self.harness, self.reference, [self.actor])
        self.stderr.write_bytes(b"peerstore ERROR Assertion failed at network.c:375.\n")
        with self.assertRaisesRegex(ValueError, "monitor-exit-evidence"):
            shutdown.finish(self.actor)
        self.actor["row"]["argv"][:0] = ["valgrind", "--tool=dhat"]
        trace = b"==43==    at 0x10E14A: client_disconnect_cb (in /ref/peerstore)\n"
        for log in (b"", b"==43==    at 0x123: another_function (in /ref/peerstore)\n" + trace,
                    trace + b"peerstore ERROR Assertion failed\n"):
            self.stderr.write_bytes(log)
            with self.assertRaisesRegex(ValueError, "monitor-exit-evidence"):
                shutdown.finish(self.actor)
        self.stderr.write_bytes(trace)
        shutdown.finish(self.actor)
        self.assertEqual(shutdown.blocked, ["sender-peerstore"])

    def test_premature_exit_wrong_signal_and_forced_kill_are_failures(self):
        self.actor["process"].poll.return_value = MONITOR_EXIT
        with self.assertRaisesRegex(ValueError, "alive-before-retirement"):
            Retirement(self.harness, self.reference, [self.actor])
        self.actor["process"].poll.return_value = None
        shutdown = Retirement(self.harness, self.reference, [self.actor])
        for code, forced in ((-9, False), (MONITOR_EXIT, True), (0, False)):
            self.actor["row"]["forced_kill"] = forced
            self.harness.finish.return_value = code
            with self.assertRaises(ValueError):
                shutdown.finish(self.actor)
        self.assertFalse(shutdown.blocked)
