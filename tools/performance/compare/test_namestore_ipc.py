"""Check NAMESTORE benchmark completion and exact replies without a daemon."""

from pathlib import Path
from struct import pack, unpack_from
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reference"))

import namestore_ipc as ipc


class Peer:
    def __init__(self, *, refused=0, stale=False, wrong_label=False):
        self.refused = refused
        self.stale = stale
        self.wrong_label = wrong_label
        self.pending = b""
        self.records = {}
        self.requests = []
        self.writes = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def shutdown(self, _):
        pass

    def settimeout(self, timeout):
        if timeout <= 0:
            raise AssertionError("nonpositive timeout")

    def recv_into(self, target):
        width = min(len(target), len(self.pending), 17)
        target[:width] = self.pending[:width]
        self.pending = self.pending[width:]
        return width

    def sendall(self, request):
        size, kind, rid = unpack_from("!HHI", request)
        if self.pending or size != len(request):
            raise AssertionError("overlapping or malformed NAMESTORE request")
        self.requests.append((kind, rid))
        if kind == 435:
            self.store(bytes(request), rid)
        elif kind == 437:
            self.lookup(bytes(request), rid)
        else:
            raise AssertionError(f"unexpected NAMESTORE message: {kind}")

    def store(self, request, rid):
        zero, transaction, sets, key_size = unpack_from("!4H", request, 8)
        if (zero, transaction, sets, key_size) != (0, 1, 1, 36) or request[16:20] != b"\0\x01\0\x14":
            raise AssertionError("STORE must use one EdDSA record set in one transaction")
        label_size, record_size, records, set_zero = unpack_from("!4H", request, 52)
        label_end = 60 + label_size
        label = request[60:label_end]
        record = request[label_end:]
        expiry, value_size, flags, type_id, value = unpack_from("!QHHII", record)
        if ((record_size, records, set_zero) != (32, 1, 0) or len(record) != record_size
                or not label.startswith(b"benchmark-") or not label.endswith(b"\0")
                or (expiry, value_size, flags, type_id) != (4_102_444_800_000_000, 4, 0x8000, 1)
                or value >> 24 != 10 or any(record[20:])):
            raise AssertionError("invalid private A record in STORE")
        scope = (request[16:52], label)
        self.writes.append((label, value & 0xffffff))
        if not self.stale or scope not in self.records:
            self.records[scope] = record
        self.pending = pack("!HHII", 12, 436, rid, self.refused)

    def lookup(self, request, rid):
        label_size, zero, filter_flags, key_size = unpack_from("!4H", request, 8)
        zone, label = request[16:52], request[52:]
        if ((zero, filter_flags, key_size) != (0, 0, 36) or len(label) != label_size
                or not label.endswith(b"\0") or zone[:4] != b"\0\x01\0\x14"):
            raise AssertionError("LOOKUP must select one EdDSA label including private records")
        record = self.records.get((zone, label), b"")
        if self.wrong_label:
            label = b"X" + label[1:]
        count = int(bool(record))
        status = 1 if record else 0
        body = pack("!IHHHhHH", rid, len(label), len(record), count, status, 0, len(zone))
        body += zone + label + record
        self.pending = pack("!HH", 4 + len(body), 438) + body


class NamestoreIpcTest(unittest.TestCase):
    def test_ready_uses_a_private_unwritten_label(self):
        peer = Peer()
        ipc.ready(peer, time.monotonic() + 2)
        self.assertEqual(peer.requests, [(437, 0)])
        self.assertEqual(peer.records, {})

    def test_replaces_one_label_per_worker_for_warmup_and_measurement(self):
        peers = [Peer(), Peer()]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.exercise(Path("private.sock"), warmup=3, operations=7, concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual((report["warmup_completed"], report["operations_completed"], report["payload_bytes"]),
                         (3, 7, 4))
        self.assertNotEqual(peers[0].writes[0][0], peers[1].writes[0][0])
        for peer, count in zip(peers, (6, 4), strict=True):
            self.assertEqual(peer.requests, [(435 if rid % 2 else 437, rid) for rid in range(1, 2 * count + 1)])
            self.assertEqual(peer.writes, [(peer.writes[0][0], sequence) for sequence in range(1, count + 1)])
            self.assertEqual(len(peer.records), 1)
            self.assertTrue(peer.closed)

    def test_rollback_wrong_lookup_scope_and_stale_record_do_not_count(self):
        for options, diagnostic, exchanges in (
                ({"refused": 5008}, "STORE returned error 5008", [435]),
                ({"wrong_label": True}, "different request, zone or label", [435, 437]),
                ({"stale": True}, "returned a different record", [435, 437, 435, 437])):
            with self.subTest(options=options):
                peer = Peer(**options)
                with patch.object(ipc, "connect", return_value=peer):
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        ipc.exercise(Path("private.sock"), warmup=1, operations=2, concurrency=1, timeout=2)
                self.assertEqual([kind for kind, _ in peer.requests], exchanges)
                self.assertTrue(peer.closed)
