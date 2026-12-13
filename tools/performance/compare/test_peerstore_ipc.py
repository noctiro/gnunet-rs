from pathlib import Path
from struct import pack, unpack, unpack_from
import time
import unittest
from unittest.mock import Mock, patch

import peerstore_ipc as ipc


class Peer:
    """Independent wire fixture with one stable record slot and round credit."""

    def __init__(self, *, store_status=1, stale=False, duplicate=False):
        self.store_status = store_status
        self.stale = stale
        self.duplicate = duplicate
        self.requests = []
        self.writes = []
        self.pending = b""
        self.record = None
        self.iteration = None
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
        size, kind = unpack_from("!HH", request)
        if size != len(request) or self.pending:
            raise AssertionError("malformed request or overlapping PEERSTORE exchanges")
        self.requests.append(kind)
        if kind == 820:
            peer, expiry, rid, options, key_len, value_len, subsystem_len, zero = unpack_from("!32sQII4H", request, 4)
            namespace = b"benchmark\0replacement\0"
            if ((expiry, options, key_len, value_len, subsystem_len, zero)
                    != (4_102_444_800_000_000, 1, 12, 1024, 10, 0) or request[60:82] != namespace
                    or self.iteration is not None):
                raise AssertionError("invalid STORE(REPLACE) request")
            if self.record is not None and peer != self.record[4:36]:
                raise AssertionError("client changed its stable record key")
            self.writes.append((peer, rid, unpack_from("!II", request, 82)))
            if not self.stale or self.record is None:
                self.record = bytes(request)
            self.pending = pack("!HHIi", 12, 827, rid, self.store_status)
        elif kind == 821:
            peer, rid, peer_set, subsystem_len, zero, key_len = unpack_from("!32sI4H", request, 4)
            if self.record is None:
                if (peer, peer_set, subsystem_len, zero, key_len, request[48:]) != (
                        bytes(32), 0, 10, 0, 0, b"benchmark\0"):
                    raise AssertionError("invalid empty namespace query")
                self.pending = pack("!HHIi", 12, 823, rid, 1)
                return
            if ((peer, peer_set, subsystem_len, zero, key_len, request[48:])
                    != (self.record[4:36], 1, 10, 0, 12, self.record[60:82])):
                raise AssertionError("keyed iteration did not select the exact stored row")
            self.iteration = rid
            self.pending = self.record_frame(rid)
        elif kind == 828:
            _, _, credit, rid = unpack("!HHQI", request)
            if credit != 1 or rid != self.iteration:
                raise AssertionError("NEXT did not grant exactly one credit for the active iterator")
            self.pending = self.record_frame(rid) if self.duplicate else pack("!HHIi", 12, 823, rid, 1)
            self.iteration = None
        else:
            raise AssertionError(f"unexpected PEERSTORE request: {kind}")

    def record_frame(self, rid):
        # RECORD has no STORE options; reserved alignment bytes are immaterial.
        return (pack("!HH", len(self.record), 822) + self.record[4:44]
                + pack("!II", rid, 0) + self.record[52:58] + b"\xff\xff" + self.record[60:])

    def recv_into(self, view):
        chunk = self.pending[:min(97, len(view))]
        view[:len(chunk)] = chunk
        self.pending = self.pending[len(chunk):]
        return len(chunk)


class PeerstoreIpcTest(unittest.TestCase):
    def test_support_monitor_requires_an_empty_initial_iteration_and_exact_sync(self):
        for size, kind in ((4, 825), (4, 822), (8, 825)):
            peer = Peer()
            peer.pending = pack("!HH", size, kind)
            peer.sendall = Mock()
            if (size, kind) == (4, 825):
                ipc.monitor_empty(peer, time.monotonic() + 2)
            else:
                with self.assertRaisesRegex(ValueError, "MONITOR_SYNC"):
                    ipc.monitor_empty(peer, time.monotonic() + 2)
            peer.sendall.assert_called_once_with(pack("!HH36x4H", 58, 824, 0, 0, 10, 1) + b"benchmark\0")

    def test_startup_checks_empty_namespace_and_leaves_one_verified_record(self):
        peer = Peer()
        deadline = time.monotonic() + 2
        ipc.verify_empty(peer, deadline)
        self.assertEqual(peer.requests, [821])
        self.assertIsNone(peer.record)
        ipc.roundtrip(peer, deadline)
        self.assertEqual(peer.requests, [821, 820, 821, 828])
        self.assertEqual(len(peer.writes), 1)
        self.assertIsNone(peer.iteration)
        self.assertFalse(peer.pending)

    def test_workers_replace_separate_keys_and_check_completion(self):
        peers = [Peer(), Peer()]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.exercise(Path("private.sock"), warmup=3, operations=7, concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual((report["warmup_completed"], report["operations_completed"], report["payload_bytes"]),
                         (3, 7, 1024))
        self.assertNotEqual(peers[0].writes[0][0], peers[1].writes[0][0])
        for peer, count in zip(peers, (6, 4)):
            self.assertEqual(peer.requests, [820, 821, 828] * count)
            self.assertEqual([marker for _, _, marker in peer.writes],
                             [(2, sequence) for sequence in range(1, count + 1)])
            self.assertEqual(len({rid for _, rid, _ in peer.writes}), count)
            self.assertIsNone(peer.iteration)
            self.assertTrue(peer.closed)

    def test_refused_write_duplicate_record_and_stale_payload_end_the_workload(self):
        for options, diagnostic, last_requests in (
                ({"store_status": -1}, "STORE returned status -1", [820]),
                ({"duplicate": True}, "ITERATE_NEXT did not return", [820, 821, 828]),
                ({"stale": True}, "unexpected namespace, key or payload", [820, 821, 828, 820, 821])):
            with self.subTest(options=options):
                peer = Peer(**options)
                with patch.object(ipc, "connect", return_value=peer):
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        ipc.exercise(Path("private.sock"), warmup=1, operations=2, concurrency=1, timeout=2)
                self.assertEqual(peer.requests, last_requests)
                self.assertTrue(peer.closed)


if __name__ == "__main__":
    unittest.main()
