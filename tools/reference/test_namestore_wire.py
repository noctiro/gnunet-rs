"""Check the observer against complete official NAMESTORE frames."""

from struct import pack
from unittest import TestCase

from daemon_compare import namestore_wire as wire


KEY = b"\0\1\0\x14" + b"k" * 32
LABEL = b"withdrawal\0"
RID = 0x01234567
EXPIRATION = 0x0123456789ABCDEF
PRIVATE_A = bytes.fromhex("00000000000f4240 0004 c000 00000001 c000023d")
PUBLIC_A = bytes.fromhex("00000000000f4240 0004 4000 00000001 c000023d")
TOMBSTONE = bytes.fromhex("0123456789abcdef 0000 a000 00010017")


def frame(kind, prefix, records=b"", *, key=KEY, label=LABEL):
    body = prefix + key + label + records
    return pack("!HH", 4 + len(body), kind) + body


def result(records, count):
    prefix = pack("!IQHHHH", RID, EXPIRATION, len(LABEL), count, len(records), len(KEY))
    return wire.record_result(frame(443, prefix, records))


def lookup_response(status, *, records=b"", count=0, reserved=0, key=KEY):
    prefix = pack("!IHHHhHH", RID, len(LABEL), count, len(records), status, reserved, len(key))
    return wire.lookup_response(frame(438, prefix, records, key=key))


class NamestoreWireTests(TestCase):
    def test_lookup_matches_scope_and_request_identity(self):
        request = frame(437, pack("!IHHHH", RID, len(LABEL), 0, 1, len(KEY)))
        self.assertEqual(wire.message_type(request), wire.LOOKUP)
        lookup = wire.lookup_request(request)
        self.assertEqual((lookup.rid, lookup.scope.label, lookup.filter), (RID, LABEL[:-1], 1))
        response = lookup_response(1, records=PRIVATE_A, count=1)
        self.assertEqual((response.rid, response.scope), (RID, lookup.scope))
        self.assertNotEqual(lookup_response(1, key=KEY[:-1] + b"u").scope, lookup.scope)
        self.assertNotIn("kkkk", repr(lookup))

    def test_found_empty_absent_and_backend_failure_keep_distinct_statuses(self):
        for status in wire.LookupStatus:
            with self.subTest(status=status):
                response = lookup_response(status)
                self.assertFalse(response.records)
                self.assertIs(response.status, status)
        for invalid in (2, -2):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                lookup_response(invalid)
        for status in (wire.LookupStatus.ABSENT, wire.LookupStatus.ERROR):
            with self.subTest(status=status), self.assertRaises(ValueError):
                lookup_response(status, records=PRIVATE_A, count=1)

    def test_records_distinguish_old_private_data_and_rust_withdrawal(self):
        data = result(PRIVATE_A + PUBLIC_A + bytes(24), 2)
        self.assertEqual((data.rid, data.scope.label, data.expiration), (RID, LABEL[:-1], EXPIRATION))
        self.assertEqual(data.records.entries[0].data, bytes((192, 0, 2, 61)))
        self.assertTrue(data.records.has_private_relative)
        self.assertFalse(data.records.is_withdrawal)
        self.assertFalse(result(PUBLIC_A, 1).records.has_private_relative)
        withdrawal = result(TOMBSTONE, 1).records
        self.assertTrue(withdrawal.is_withdrawal)
        self.assertFalse(withdrawal.has_private_relative)
        self.assertFalse(result(TOMBSTONE + PRIVATE_A, 2).records.is_withdrawal)

    def test_invalid_extent_padding_and_markers_are_rejected(self):
        for records, count in ((PRIVATE_A[:-1], 1), (PRIVATE_A, 2), (PRIVATE_A + b"!", 1), (b"\0", 0)):
            with self.subTest(count=count, size=len(records)), self.assertRaises(ValueError):
                result(records, count)
        with self.assertRaises(ValueError):
            lookup_response(1, reserved=1)
        with self.assertRaises(ValueError):
            lookup_response(1, key=b"\0" + KEY[1:-1])
        with self.assertRaises(ValueError):
            wire.lookup_request(frame(437, pack("!IHHHH", RID, len(LABEL), 0, 0, len(KEY)),
                                      label=LABEL[:-2] + b"\0\xff"))
