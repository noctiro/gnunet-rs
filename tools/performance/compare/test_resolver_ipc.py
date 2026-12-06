from ipaddress import ip_address
from pathlib import Path
import socket
from struct import pack, unpack_from
import time
import unittest
from unittest.mock import patch

import resolver_ipc as ipc


QUERIES = (("test-v4.test", ip_address("192.0.2.7")),
           ("test-v6.test", ip_address("2001:db8::7")))
ANSWERS = {
    socket.AF_INET: (b"test-v4.test\0", bytes.fromhex("c0000207")),
    socket.AF_INET6: (b"test-v6.test\0", bytes.fromhex("20010db8000000000000000000000007")),
}


class Peer:
    """Independent RESOLVER exchange with deliberately split reads."""

    def __init__(self, failure=None):
        self.failure = failure
        self.requests = []
        self.pending = b""
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def shutdown(self, how):
        pass

    def settimeout(self, seconds):
        if seconds <= 0:
            raise AssertionError("nonpositive socket timeout")

    def sendall(self, request):
        size, kind, forward, family, identifier = unpack_from("!HHii4s", request)
        hostname, address = ANSWERS[family]
        if (self.pending or (size, kind, forward) != (len(request), 4, 0)
                or identifier != pack("=I", len(self.requests) + 1) or request[16:] != hostname):
            raise AssertionError("invalid or overlapping RESOLVER request")
        self.requests.append(family)
        changed_id = pack("=I", len(self.requests) + 1)
        answer = (pack("!HH", 8 + len(address), 5)
                  + (changed_id if self.failure == "answer-id" else identifier)
                  + (bytes(len(address)) if self.failure == "wrong-address" else address))
        end = pack("!HH", 8, 5) + (changed_id if self.failure == "end-id" else identifier)
        self.pending = {
            "missing-answer": end,
            "duplicate": answer + answer + end,
            "wrong-type": pack("!HH", 8 + len(address), 6) + answer[4:] + end,
            "truncated": answer + end[:-1],
        }.get(self.failure, answer + end)

    def recv_into(self, view):
        chunk = self.pending[:min(3, len(view))]
        view[:len(chunk)] = chunk
        self.pending = self.pending[len(chunk):]
        return len(chunk)


class ResolverIpcTest(unittest.TestCase):
    def test_ready_checks_both_families_over_one_connection(self):
        peer = Peer()
        ipc.ForwardHosts(QUERIES).ready(peer, time.monotonic() + 2)
        self.assertEqual(peer.requests, [socket.AF_INET, socket.AF_INET6])
        self.assertFalse(peer.pending)

    def test_workers_alternate_families_and_close_persistent_clients(self):
        peers = [Peer(), Peer()]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.ForwardHosts(QUERIES).exercise(Path("private.sock"), warmup=2,
                                                       operations=6, concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual((report["warmup_completed"], report["operations_completed"]), (2, 6))
        for peer, families in zip(peers, ([socket.AF_INET, socket.AF_INET6], [socket.AF_INET6, socket.AF_INET])):
            self.assertEqual(peer.requests, families * 2)
            self.assertFalse(peer.pending)
            self.assertTrue(peer.closed)

    def test_rejects_wrong_answer_frames_and_incomplete_exchanges(self):
        for failure, error, diagnostic in (
                ("missing-answer", ValueError, "expected address frame"),
                ("wrong-type", ValueError, "expected address frame"),
                ("wrong-address", ValueError, "unexpected request ID or address"),
                ("answer-id", ValueError, "unexpected request ID or address"),
                ("duplicate", ValueError, "did not end after one address"),
                ("end-id", ValueError, "END returned an unexpected request ID"),
                ("truncated", ConnectionError, "peer closed")):
            with self.subTest(failure=failure), self.assertRaisesRegex(error, diagnostic):
                ipc.ForwardHosts(QUERIES).ready(Peer(failure), time.monotonic() + 2)


if __name__ == "__main__":
    unittest.main()
