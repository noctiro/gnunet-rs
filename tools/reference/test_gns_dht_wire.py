"""Compare local GNS/DHT observations against the checked-in official blocks."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from unittest import TestCase

from daemon_compare import gns_dht_wire as wire
from daemon_compare.frame_relay import Direction
from daemon_compare.gns_peer import MAX_WITNESS_BYTES, PeerTrace, Round, replay_witness


FIXTURES = Path(__file__).resolve().parents[2] / "crates/gnunet-gnscrypto/tests/fixtures"
RID = b"\0\x82\x01\x00\xff\x99\x33\x81"


def fixture(zone_type):
    return tuple((FIXTURES / f"{zone_type}_ascii-{suffix}.bin").read_bytes()
                 for suffix in ("block", "query"))


def frame(kind, body, payload=b""):
    return pack("!HH", 4 + len(body) + len(payload), kind) + body + payload


def put(payload, key, expire, *, kind=11, options=1):
    return frame(142, pack("!IIIQ64s", kind, options, 5, expire, key), payload)


def get(key, *, kind=11, options=1, extra=b""):
    return frame(143, pack("!III64s8s", options, 10, kind, key, RID), extra)


def result(payload, key, expire, *, reserved=0, options=0, put_path=0, get_path=0, rid=RID):
    return frame(145, pack("!IIIII8sQ64s", 11, reserved, options, put_path, get_path, rid, expire, key), payload)


def monitor_get(key, hops, *, options=1, reserved=0):
    return frame(149, pack("!IIIII64s", options, 11, hops, 10, reserved, key))


def monitor_put(payload, key, expire, hops, *, options=1, path=0):
    return frame(151, pack("!IIIIIQ64s", options, 11, hops, 5, path, expire, key), payload)


class GnsDhtWireTests(TestCase):
    def test_official_block_identity_crosses_cache_put_and_exact_result(self):
        for zone_type in ("pkey", "edkey"):
            with self.subTest(zone_type=zone_type):
                payload, key = fixture(zone_type)
                expiration = int.from_bytes(payload[104:112], "big")
                fingerprint = wire.block(payload)
                self.assertEqual((fingerprint.key, fingerprint.expiration, fingerprint.digest),
                                 (key, expiration, sha256(payload).digest()))
                self.assertEqual(wire.publication(put(payload, key, expiration)), fingerprint)
                request = wire.lookup(get(key))
                self.assertEqual((request.key, request.rid), (key, RID))
                response = wire.lookup_result(result(payload, key, expiration))
                self.assertEqual((response.lookup, response.block), (request, fingerprint))

    def test_matching_key_and_expiration_do_not_hide_a_different_block(self):
        payload, _ = fixture("edkey")
        original = wire.block(payload)
        # A structurally valid but unauthenticated block: equality must cover the whole blob.
        changed = wire.block(payload[:-1] + bytes([payload[-1] ^ 1]))
        self.assertEqual((original.key, original.expiration), (changed.key, changed.expiration))
        self.assertNotEqual(original, changed)

    def test_malformed_blocks_and_envelope_mismatches_fail(self):
        payload, key = fixture("edkey")
        expiry = wire.block(payload).expiration
        for corrupt in (payload[:111], payload[:-1], payload[:4] + bytes(4) + payload[8:],
                        pack("!I", 113) + payload[4:113]):
            with self.subTest(length=len(corrupt)), self.assertRaises(ValueError):
                wire.block(corrupt)
        for encode, decode in ((put, wire.publication), (result, wire.lookup_result)):
            with self.subTest(encode=encode.__name__):
                for case in (encode(payload, key, expiry)[:-1], encode(payload, bytes(64), expiry),
                             encode(payload, key, expiry + 1), get(key)):
                    with self.assertRaises(ValueError):
                        decode(case)

    def test_only_exact_pathless_gns_is_in_scope(self):
        payload, key = fixture("pkey")
        expiry = wire.block(payload).expiration
        for invalid in (get(key, options=4), get(key, kind=8), get(key, extra=b"!"), get(key)[:87]):
            with self.assertRaises(ValueError):
                wire.lookup(invalid)
        with self.assertRaises(ValueError):
            wire.publication(put(payload, key, expiry, options=8))
        for metadata in ({"reserved": 1}, {"options": 8}, {"put_path": 1}, {"get_path": 1}):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                wire.lookup_result(result(payload, key, expiry, **metadata))

    def test_peer_readback_rejects_a_replicated_copy_or_unrelated_result_after_restart(self):
        payload, key = fixture("edkey")
        block = wire.block(payload)
        trace = PeerTrace(with_credentials=True)
        request, reply = Direction.REQUEST, Direction.REPLY
        publication = put(payload, key, block.expiration)
        with self.assertRaisesRegex(ValueError, "has no original relay connection"):
            trace.source(1, request, wire.PUT, publication)
        self.assertFalse(trace.published_blocks)
        trace.open_connection("source", 1, [100, 1000, 1000], [101, 1000, 1000])
        trace.source(1, request, wire.PUT, publication)
        trace.open_connection("warm", 1, [102, 1000, 1000], [103, 1000, 1000])
        incoming = monitor_put(payload, key, block.expiration, 1, options=0x8001)
        trace.warm_reader(1, reply, wire.MONITOR_PUT, incoming)
        renewed = payload[:-1] + bytes([payload[-1] ^ 1])
        repeated = monitor_put(renewed, key, block.expiration, 1)
        with self.assertRaisesRegex(ValueError, "did not receive the source"):
            trace.warm_reader(1, reply, wire.MONITOR_PUT, repeated)
        trace.source(1, request, wire.PUT, put(renewed, key, block.expiration))
        trace.warm_reader(1, reply, wire.MONITOR_PUT, repeated)
        other, other_key = fixture("pkey")
        with self.assertRaisesRegex(ValueError, "different or late"):
            trace.source(1, request, wire.PUT, put(other, other_key, wire.block(other).expiration))
        trace.begin(Round.ISOLATED)
        with self.assertRaisesRegex(ValueError, "different or late"):
            trace.source(1, request, wire.PUT, publication)
        with self.assertRaisesRegex(ValueError, "late GNS PUT"):
            trace.source(1, reply, wire.MONITOR_PUT, incoming)
        trace.open_connection("cold", 1, [104, 1000, 1000], [105, 1000, 1000])
        with self.assertRaisesRegex(ValueError, "new copy by PUT"):
            trace.cold_reader(1, request, wire.PUT, publication)
        trace.open_connection("cold", 2, [106, 1000, 1000], [105, 1000, 1000])
        trace.cold_reader(1, request, wire.GET, get(key))
        response = result(payload, key, block.expiration)
        with self.assertRaisesRegex(ValueError, "not the exact block"):
            trace.cold_reader(1, reply, wire.RESULT, response)
        trace.cold_reader(2, reply, wire.MONITOR_GET, monitor_get(key, 0))
        trace.begin(Round.CONNECTED)
        with self.assertRaisesRegex(ValueError, "new copy by PUT"):
            trace.cold_reader(2, reply, wire.MONITOR_PUT, incoming)
        trace.cold_reader(1, request, wire.GET, get(key))
        trace.cold_reader(2, reply, wire.MONITOR_GET, monitor_get(key, 0))
        with self.assertRaisesRegex(ValueError, "not the exact block"):
            trace.cold_reader(2, reply, wire.RESULT, response)
        trace.open_connection("source", 2, [107, 1000, 1000], [101, 1000, 1000])
        trace.source(2, reply, wire.MONITOR_GET, monitor_get(key, 1, options=0x8001))
        observation = frame(150, pack("!IIIIIQ64s", 11, 0, 1, 0, 0, block.expiration, key), payload)
        trace.cold_reader(2, reply, wire.MONITOR_RESULT, observation)
        trace.cold_reader(1, reply, wire.RESULT, response)
        self.assertEqual((trace.warm_hops, trace.source_hops, trace.result), (1, 1, block))
        self.assertTrue(trace.monitored_result)

        frozen = trace.witness_bytes()
        checked = replay_witness(frozen, require_credentials=True)
        self.assertEqual(checked.published_blocks, {block, wire.block(renewed)})
        self.assertEqual((checked.warm_hops, checked.source_hops, checked.result), (1, 1, block))
        self.assertTrue(checked.monitored_result)
        self.assertEqual(checked.witness_bytes(), frozen)
        self.assertEqual(checked.frames[-1], ("cold", 1, reply, wire.RESULT))
        self.assertEqual(checked.connections["cold", 1][0].pid, 104)
        self.assertEqual(checked.connections["cold", 1][1].pid, 105)
        self.assertEqual(checked.connections["warm", 1][1].pid, 103)

        legacy = json.loads(frozen)
        legacy = json.dumps({"schema": 1, "events": [event for event in legacy["events"] if event[0] != "open"]}).encode()
        self.assertEqual(replay_witness(legacy).result, block)
        with self.assertRaisesRegex(ValueError, "lacks Unix relay credentials"):
            replay_witness(legacy, require_credentials=True)

        def wrong_connection(events):
            events[-1][1] = 3

        def wrong_rid(events):
            events[-1][3] = result(payload, key, block.expiration, rid=bytes(8)).hex()

        def early_reconnect(events):
            events.remove(["begin", "CONNECTED"])
            events.insert(events.index(["begin", "ISOLATED"]) + 1, ["begin", "CONNECTED"])

        def late_publication(events):
            events.append(events[1])

        def missing_result(events):
            events.pop()

        def mismatched_monitor(events):
            events[-1][3] = result(renewed, key, block.expiration).hex()

        def missing_connection(events):
            events.pop(0)

        def late_connection(events):
            events.insert(1, events.pop(0))

        def duplicate_connection(events):
            events.insert(0, events[0])

        def invalid_credential(events):
            events[0][3][0] = True

        for change, failure in ((wrong_connection, "has no original relay connection"),
                                (wrong_rid, "not the exact block"),
                                (early_reconnect, "invalid GNS peer lookup order"),
                                (late_publication, "different or late GNS block"),
                                (missing_connection, "has no original relay connection"),
                                (late_connection, "has no original relay connection"),
                                (duplicate_connection, "invalid or duplicate GNS relay connection"),
                                (invalid_credential, "invalid GNS relay peer credentials"),
                                (mismatched_monitor, "incomplete GNS peer witness"),
                                (missing_result, "incomplete GNS peer witness")):
            with self.subTest(change=change.__name__):
                mutated = json.loads(frozen)
                change(mutated["events"])
                with self.assertRaisesRegex(ValueError, failure):
                    replay_witness(json.dumps(mutated).encode("ascii"))

    def test_peer_witness_cannot_start_with_an_unowned_cold_frame(self):
        _, key = fixture("edkey")
        raw = json.dumps({"schema": 1, "events": [["cold", 1, "REPLY", monitor_get(key, 0).hex()]]})
        with self.assertRaisesRegex(ValueError, "before the original GNS PUT"):
            replay_witness(raw.encode("ascii"))
        with self.assertRaisesRegex(ValueError, "exceeds its byte limit"):
            replay_witness(b" " * (MAX_WITNESS_BYTES + 1))
