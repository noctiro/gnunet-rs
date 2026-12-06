from hashlib import sha512
from pathlib import Path
from struct import pack, unpack, unpack_from
import time
import unittest
from unittest.mock import patch

import datastore_ipc as ipc


class Peer:
    """Independent wire fixture with a key index and fragmented reads."""

    def __init__(self, *, payload_bytes=1024, alter=lambda kind, frame: frame, records=None):
        self.alter = alter
        self.payload_bytes = payload_bytes
        self.request_types = []
        self.keys = set()
        self.single_record = records is None
        self.records = {} if records is None else records
        self.lookups = []
        self.pending = b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def settimeout(self, seconds):
        if seconds <= 0:
            raise AssertionError("nonpositive socket timeout")

    def sendall(self, request):
        length, kind = unpack_from("!HH", request)
        if length != len(request) or self.pending:
            raise AssertionError("invalid framing or overlapping DATASTORE requests")
        self.request_types.append(kind)
        if kind == 95:
            fields = unpack_from("!7IQQ", request, 4)
            key, payload = request[48:112], request[112:]
            if fields != (0, self.payload_bytes, 8, 17, 2, 3, 0, 0, 4_102_444_800_000_000):
                raise AssertionError("invalid PUT metadata")
            if (key in self.records or (self.single_record and self.records)
                    or len(payload) != self.payload_bytes or key != sha512(payload).digest()):
                raise AssertionError("invalid new PUT record")
            self.keys.add(key)
            self.records[key] = request
        elif kind == 104:
            _, _, block_type, cursor, random, key = unpack("!HHIQI64s", request)
            if (block_type, cursor, random) != (8, 0, 0):
                raise AssertionError("incorrect GET_KEY selector")
            self.lookups.append(key)
            record = self.records.get(key)
            if record is None:
                self.pending = self.alter(kind, pack("!HH", 4, 101))
                return
            # Alignment bytes and UID may differ from the request.
            frame = pack("!HH", len(record), 100) + record[4:28]
            frame += pack("!IQ", 0xABCD, 123_456) + record[40:]
            self.pending = self.alter(kind, frame)
            return
        elif kind == 102:
            fields = unpack_from("!7IQQ", request, 4)
            record = self.records.get(request[48:112])
            if fields != (0, self.payload_bytes, 0, 0, 0, 0, 0, 0, 0) or record is None or request[48:] != record[48:]:
                raise AssertionError("REMOVE did not identify the exact key and value")
            del self.records[request[48:112]]
        elif kind == 97:
            if request != pack("!HHIQI", 20, 97, 0, 0, 0) or self.records:
                raise AssertionError("read-only startup tried to inspect a different cursor or a live row")
            self.pending = self.alter(kind, pack("!HH", 4, 101))
            return
        else:
            raise AssertionError(f"unexpected request: {kind}")
        self.pending = self.alter(kind, pack("!HHiQ", 16, 94, 1, 8))

    def recv_into(self, view):
        chunk = self.pending[:min(113, len(view))]
        view[:len(chunk)] = chunk
        self.pending = self.pending[len(chunk):]
        return len(chunk)


class DatastoreIpcTest(unittest.TestCase):
    def test_startup_check_sends_only_read_only_get(self):
        peer = Peer()
        ipc.verify_empty(peer, time.monotonic() + 2)
        self.assertEqual(peer.request_types, [97])

    def test_roundtrip_uses_one_exact_record_and_removes_it(self):
        peer = Peer()
        ipc.Records().ready(peer, time.monotonic() + 2)
        self.assertEqual(peer.request_types, [97, 95, 104, 102])
        self.assertFalse(peer.records)
        self.assertFalse(peer.pending)

    def test_failures_stop_without_replay(self):
        def reject_put(kind, frame):
            return pack("!HHiQ", 20, 94, -1, 0) + b"bad\0" if kind == 95 else frame

        def change_byte(offset):
            def alter(kind, frame):
                if kind != 104:
                    return frame
                return frame[:offset] + bytes((frame[offset] ^ 1,)) + frame[offset + 1:]
            return alter

        for alter, detail, order in (
            (reject_put, "PUT returned status -1", [95]),
            (change_byte(43), "record metadata", [95, 104]),
            (change_byte(48), "key or payload", [95, 104]),
            (change_byte(112), "key or payload", [95, 104]),
            (lambda kind, frame: frame[:-1] if kind == 102 else frame, "closed during response", [95, 104, 102]),
        ):
            with self.subTest(detail=detail):
                peer = Peer(alter=alter)
                with self.assertRaisesRegex((ValueError, ConnectionError), detail):
                    ipc.Records().ready(peer, time.monotonic() + 2)
                self.assertEqual(peer.request_types, [97, *order])

    def test_exercise_has_one_transaction_at_a_time_per_persistent_client(self):
        size = 32 * 1024
        peers = [Peer(payload_bytes=size), Peer(payload_bytes=size)]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.Records(size).exercise(Path("private.sock"), warmup=3, operations=7,
                                                concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual(report["operations_completed"], 7)
        self.assertEqual(report["warmup_completed"], 3)
        self.assertEqual(report["payload_bytes"], size)
        self.assertEqual(report["verified_record_bytes_per_second"], size * report["operations_per_second"])
        self.assertTrue(peers[0].keys.isdisjoint(peers[1].keys))
        for peer, count in zip(peers, (6, 4)):
            self.assertEqual(peer.request_types, [95, 104, 102] * count)
            self.assertFalse(peer.records)

    def test_retained_workload_rotates_keys_across_read_only_clients(self):
        records = {}
        writer = Peer(records=records)
        workload = ipc.RetainedRecords(6, 1024)
        workload.seed(writer, time.monotonic() + 2)
        self.assertEqual(writer.request_types, [95] * 6)
        self.assertEqual(len(records), 6)
        readers = [Peer(records=records), Peer(records=records)]
        with patch.object(ipc, "connect", side_effect=readers):
            result = workload.exercise(Path("private.sock"), warmup=2, operations=6,
                                       concurrency=2, timeout=2)
        self.assertEqual(result["operations_completed"], 6)
        self.assertEqual(result["verified_record_bytes_per_second"], 1024 * result["operations_per_second"])
        self.assertEqual({key for reader in readers for key in reader.lookups}, writer.keys)
        self.assertTrue(set(readers[0].lookups).isdisjoint(readers[1].lookups))
        self.assertTrue(all(reader.request_types == [104] * 4 for reader in readers))
        self.assertEqual(records.keys(), writer.keys)

    def test_reopen_checks_first_then_fails_full_verification_on_missing_record(self):
        workload = ipc.RetainedRecords(4, 1024)
        records = {}
        workload.seed(Peer(records=records), time.monotonic() + 2)
        records.popitem()
        reader = Peer(records=records)
        workload.ready(reader, time.monotonic() + 2)
        with self.assertRaisesRegex(ValueError, "expected DATA frame"):
            workload.verify(reader, time.monotonic() + 2)
        self.assertEqual(reader.request_types, [104] * 5)

    def test_record_sizes_are_bounded(self):
        for size in (7, 32 * 1024 + 1):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "DATASTORE payload"):
                ipc.Records(size)

    def test_retained_fixture_is_bounded(self):
        for count, size in ((1, 1024), (8193, 1024), (1024, 32768)):
            with self.subTest(count=count, size=size), self.assertRaisesRegex(ValueError, "retained DATASTORE"):
                ipc.RetainedRecords(count, size)


if __name__ == "__main__":
    unittest.main()
