"""Check the NAT benchmark on local wire fixtures, without service processes."""

from contextlib import contextmanager
from pathlib import Path
from struct import pack
import sys
from threading import Event
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reference"))

from daemon_compare.nat_contract import FIXTURES

import nat_ipc as ipc
from ipc_workload import connect as connect_unix


V4_BOUND = bytes.fromhex("08267f000001") + bytes(8)
V4_CANDIDATE = bytes.fromhex("796e7f000001") + bytes(8)
V6_BOUND = bytes.fromhex("0826") + bytes(19) + b"\x01" + bytes(4)
V6_CANDIDATE = bytes.fromhex("796e") + V6_BOUND[2:]


def registration(sockaddr):
    return pack("!HHBBHH", 22 + len(sockaddr), 1060, 1, 17, 12, 1) + sockaddr + b"nat-interop\0"


def notification(sockaddr, *, kind=1064, added=1, address_class=260):
    return pack("!HHiI", 12 + len(sockaddr), kind, added, address_class) + sockaddr


class Peer:
    def __init__(self, expected, reply):
        self.expected = expected
        self.reply = reply
        self.sent = False
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.closed = True

    def settimeout(self, seconds):
        if seconds <= 0:
            raise AssertionError("nonpositive socket timeout")

    def sendall(self, request):
        if self.sent or self.closed or request != self.expected:
            raise AssertionError("wrong or repeated NAT registration")
        self.sent = True

    def recv_into(self, view):
        if not self.sent or self.closed:
            raise AssertionError("notification read outside an open registration")
        chunk = self.reply[:min(len(view), 5)]
        self.reply = self.reply[len(chunk):]
        view[:len(chunk)] = chunk
        return len(chunk)


class NatIpcTest(unittest.TestCase):
    def test_native_linux_darwin_and_freebsd_layouts(self):
        for platform, family, prefix in (("linux", 10, pack("=H", 10)),
                                         ("darwin", 30, b"\x1c\x1e"),
                                         ("freebsd14", 28, b"\x1c\x1c")):
            with self.subTest(platform=platform), patch.object(ipc.sys, "platform", platform), \
                    patch.object(ipc.socket, "AF_INET6", family):
                address = prefix if platform == "linux" else b"\0" + prefix[1:]
                client = Peer(registration(prefix + V6_BOUND), notification(address + V6_CANDIDATE))
                ipc.Registration(FIXTURES["nat_ipv6"]).ready(client, time.monotonic() + 2)
                self.assertTrue(client.sent)
                self.assertEqual(client.reply, b"")

    def test_each_exchange_owns_a_fresh_client_and_only_measured_clients_are_timed(self):
        prefix = pack("=H", 2)
        peers = []
        measured = False

        def connect(path, deadline, *, canceled):
            self.assertEqual(path, Path("nat.sock"))
            self.assertGreater(deadline, time.monotonic())
            self.assertFalse(canceled.is_set())
            peer = Peer(registration(prefix + V4_BOUND), notification(prefix + V4_CANDIDATE))
            peers.append((measured, peer))
            return peer

        @contextmanager
        def measure():
            nonlocal measured
            self.assertEqual(len(peers), 3)
            self.assertTrue(all(peer.closed for _, peer in peers))
            measured = True
            yield
            self.assertTrue(all(peer.closed for _, peer in peers))

        with patch.object(ipc.sys, "platform", "linux"), patch.object(ipc, "connect", side_effect=connect):
            row = ipc.Registration(FIXTURES["nat"]).exercise(Path("nat.sock"), warmup=3, operations=7,
                                                              concurrency=2, timeout=2, measurement=measure)
        self.assertEqual((row["warmup_completed"], row["operations_completed"], row["concurrency"]), (3, 7, 2))
        self.assertEqual([sampled for sampled, _ in peers], [False] * 3 + [True] * 7)
        self.assertTrue(all(peer.sent and peer.closed and not peer.reply for _, peer in peers))

    def test_one_failed_registration_interrupts_a_sibling_blocked_in_receive(self):
        prefix = pack("=H", 2)
        expected = registration(prefix + V4_BOUND)
        waiting, interrupted = Event(), Event()

        class Blocked(Peer):
            def recv_into(self, _view):
                waiting.set()
                if not interrupted.wait(3):
                    raise AssertionError("failed workload did not interrupt active I/O")
                return 0

            def shutdown(self, _how):
                interrupted.set()

        class Rejected(Peer):
            def recv_into(self, view):
                if not waiting.wait(3):
                    raise AssertionError("sibling never entered the exchange")
                return super().recv_into(view)

        blocked = Blocked(expected, b"")
        rejected = Rejected(expected, notification(prefix + V4_CANDIDATE, added=0))
        with patch.object(ipc.sys, "platform", "linux"), patch.object(ipc, "connect", side_effect=(blocked, rejected)):
            with self.assertRaisesRegex(ValueError, "manual global address"):
                ipc.Registration(FIXTURES["nat"]).exercise(Path("nat.sock"), warmup=0, operations=2,
                                                          concurrency=2, timeout=5)
        self.assertTrue(interrupted.is_set())
        self.assertTrue(blocked.closed and rejected.closed)

    def test_canceling_pending_connect_closes_the_attempt_without_retrying(self):
        canceled = Event()
        closed = Event()

        class Pending:
            def settimeout(self, timeout):
                if not 0 < timeout < 1:
                    raise AssertionError("cancelable connect should use a short polling interval")

            def connect(self, _endpoint):
                canceled.set()
                raise TimeoutError("still pending")

            def close(self):
                closed.set()

        with patch.object(ipc.socket, "socket", return_value=Pending()) as sockets:
            with self.assertRaises(ConnectionAbortedError):
                connect_unix(Path("nat.sock"), time.monotonic() + 5, canceled=canceled)
        sockets.assert_called_once()
        self.assertTrue(closed.is_set())

    def test_wrong_frame_class_or_endpoint_fails(self):
        prefix = pack("=H", 2)
        with patch.object(ipc.sys, "platform", "linux"):
            workload = ipc.Registration(FIXTURES["nat"])
        expected = registration(prefix + V4_BOUND)
        address = prefix + V4_CANDIDATE
        for reply, error, detail in (
                (notification(address, kind=1063), ValueError, "expected ADDRESS_CHANGE"),
                (notification(address, added=0), ValueError, "manual global address"),
                (notification(address, address_class=4), ValueError, "manual global address"),
                (notification(prefix + V4_BOUND), ValueError, "wrong native endpoint"),
                (notification(address)[:-1], ConnectionError, "closed during response")):
            with self.subTest(detail=detail), self.assertRaisesRegex(error, detail):
                workload.ready(Peer(expected, reply), time.monotonic() + 2)


if __name__ == "__main__":
    unittest.main()
