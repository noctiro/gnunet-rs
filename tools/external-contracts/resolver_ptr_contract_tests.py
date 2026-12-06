"""Reject PTR evidence that only looks like a successful comparison."""

from copy import deepcopy
import unittest

from resolver_ptr_contract import check_query, check_stdout


IPV4 = ("reverse-ipv4", "192.0.2.9",
        b"\x019\x012\x010\x03192\x07IN-ADDR\x04arpa\0\0\x0c\0\x01")
IPV6 = ("reverse-ipv6", "2001:db8::9",
        b"\x019" + b"\x010" * 23 + b"\x018\x01b\x01d\x010\x011\x010\x010\x012"
        b"\x03ip6\x04arpa\0\0\x0c\0\x01")


def fixture(profile):
    role, address, question = profile
    first_label = b"ptr" + role[-1].encode() + b"-" + b"0123456789abcdef01234567"
    rdata = b"\x1d" + first_label + b"\x08resolver\x04test\0"
    request = b"\x71\x79\x01\0\0\x01\0\0\0\0\0\0" + question
    reply = (b"\x71\x79\x81\x80\0\x01\0\x01\0\0\0\0" + question
             + b"\xc0\x0c\0\x0c\0\x01\0\0\0\x3c\0\x2d" + rdata)
    name = first_label.decode() + ".resolver.test"
    query = {"address": address, "expected_name": name, "exchanges": [
        {"peer": ["127.0.0.1", 50501], "query_hex": request.hex(), "reply_hex": reply.hex()},
    ]}
    checks = {role + "-ptr-exchange": {"passed": True}, role + "-resolved-name": {"passed": True,
              "observation": {"stdout_prefix": name + "\n", "expected": name}}}
    return role, query, checks


class PtrEvidence(unittest.TestCase):
    def test_ipv4_and_ipv6_require_the_exact_dns_name(self):
        for profile in (IPV4, IPV6):
            role, query, checks = fixture(profile)
            with self.subTest(role=role):
                check_query(query, role, checks)
                name = (query["expected_name"] + "\n").encode()
                check_stdout(name, query)
                for invalid in (query["address"].encode() + b"\n", name + b"extra\n", name[:-1]):
                    with self.assertRaisesRegex(ValueError, "single PTR name"):
                        check_stdout(invalid, query)

    def test_detached_or_changed_query_cannot_pass(self):
        role, query, checks = fixture(IPV4)
        exchange, = query["exchanges"]
        packet = bytes.fromhex(exchange["query_hex"])
        for offset, byte in ((2, 0x21), (5, 2), (7, 1), (9, 1), (11, 1), (13, ord("8")), (-3, 1), (-1, 3)):
            bad = bytearray(packet)
            bad[offset] = byte
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "IN/PTR question"):
                check_query(query | {"exchanges": [exchange | {"query_hex": bad.hex()}]}, role, checks)
        for peer in (["198.51.100.2", 50501], ["127.0.0.1", 0], ["127.0.0.1", True], ["127.0.0.1", 65536]):
            with self.subTest(peer=peer), self.assertRaisesRegex(ValueError, "private loopback"):
                check_query(query | {"exchanges": [exchange | {"peer": peer}]}, role, checks)

    def test_mismatched_reply_cannot_pass_with_successful_stdout(self):
        role, query, checks = fixture(IPV6)
        exchange, = query["exchanges"]
        packet = bytes.fromhex(exchange["reply_hex"])
        answer = 12 + len(IPV6[2])
        for offset, byte in ((0, 0), (2, 0x80), (3, 0x83), (7, 2), (9, 1), (11, 1), (14, 2),
                             (answer + 1, 0x0d), (answer + 3, 1), (answer + 9, 1),
                             (answer + 11, 0x2b), (answer + 14, ord("a"))):
            bad = bytearray(packet)
            bad[offset] = byte
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "original question and answer"):
                check_query(query | {"exchanges": [exchange | {"reply_hex": bad.hex()}]}, role, checks)
        for bad in (packet[:-1], packet + b"\0"):
            with self.subTest(packet_size=len(bad)), self.assertRaisesRegex(ValueError, "original question and answer"):
                check_query(query | {"exchanges": [exchange | {"reply_hex": bad.hex()}]}, role, checks)

    def test_receipt_requires_bounded_exchanges_and_matching_observations(self):
        role, query, checks = fixture(IPV4)
        exchange, = query["exchanges"]
        for exchanges in ([], [exchange] * 9):
            with self.subTest(count=len(exchanges)), self.assertRaisesRegex(ValueError, "excessive original"):
                check_query(query | {"exchanges": exchanges}, role, checks)
        wrong_check = deepcopy(checks)
        wrong_check[role + "-resolved-name"]["observation"]["stdout_prefix"] = query["address"] + "\n"
        with self.assertRaisesRegex(ValueError, "checks do not match"):
            check_query(query, role, wrong_check)
        with self.assertRaisesRegex(ValueError, "fixture name"):
            check_query(query | {"expected_name": query["expected_name"].upper()}, role, checks)
        with self.assertRaisesRegex(ValueError, "encoding or size"):
            check_query(query | {"exchanges": [exchange | {"query_hex": "00 " * 12}]}, role, checks)


if __name__ == "__main__":
    unittest.main()
