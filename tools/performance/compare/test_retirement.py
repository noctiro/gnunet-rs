"""Exercise the narrow upstream shutdown boundary with real harness checks."""

import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from daemon_compare.peerstore_contract import MONITOR_BLOCKER, MONITOR_EXIT, MONITOR_REVISION
from daemon_compare.processes import Harness
from retirement import PerformanceHarness, Retirement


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

    def test_support_monitor_lives_until_service_exit_and_requires_eof(self):
        for extra in (b"", b"unexpected"):
            client, server = socket.socketpair()
            with (self.subTest(extra=extra), server, PerformanceHarness(Path("out"), {}) as harness,
                  patch("retirement.connect", return_value=client),
                  patch("retirement.peer_credentials", return_value=(self.actor["process"].pid, os.geteuid(), 0))):
                server.sendall(b"\x00\x04\x03\x39")
                harness.ready_peerstore(self.actor, Path("private.sock"))
                self.assertEqual(len(server.recv(58)), 58)

                def finish(owner):
                    self.assertIs(owner, self.actor)
                    self.assertNotEqual(client.fileno(), -1)
                    server.sendall(extra)
                    server.close()
                    return 0

                with patch.object(Harness, "finish", side_effect=finish):
                    if extra:
                        with self.assertRaisesRegex(ValueError, "monitor-eof"):
                            harness.finish(self.actor)
                    else:
                        self.assertEqual(harness.finish(self.actor), 0)
                self.assertEqual(client.fileno(), -1)

    def test_early_monitor_eof_and_unexpected_data_cannot_pass_retirement(self):
        for message in (b"", b"unexpected"):
            client, server = socket.socketpair()
            with (self.subTest(message=message), server, PerformanceHarness(Path("out"), {}) as harness,
                  patch.object(Harness, "finish") as finish):
                client.settimeout(2)
                harness.monitors[self.actor["process"]] = client
                server.sendall(message)
                server.close()
                with self.assertRaisesRegex(ValueError, "monitor-open-before-stop"):
                    harness.finish(self.actor)
                finish.assert_not_called()
                self.assertEqual(client.gettimeout(), 2)
                self.assertEqual(client.recv(32), message)
            self.assertEqual(client.fileno(), -1)

    def test_monitor_error_preserves_cleanup_ownership(self):
        with PerformanceHarness(Path("out"), {}) as harness, patch.object(Harness, "finish") as finish:
            stream = Mock(recv=Mock(side_effect=ConnectionResetError))
            harness.monitors[self.actor["process"]] = stream
            with self.assertRaises(ConnectionResetError):
                harness.finish(self.actor)
            finish.assert_not_called()
            stream.settimeout.assert_called_once_with(stream.gettimeout.return_value)
        stream.close.assert_called_once_with()

    def test_monitor_is_released_after_failed_startup(self):
        client, server = socket.socketpair()
        with (server, patch("retirement.connect", return_value=client),
              patch("retirement.peer_credentials", return_value=(0, os.geteuid(), 0)),
              self.assertRaisesRegex(ValueError, "owns-listener"), PerformanceHarness(Path("out"), {}) as harness):
            harness.ready_peerstore(self.actor, Path("private.sock"))
        self.assertEqual(client.fileno(), -1)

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
