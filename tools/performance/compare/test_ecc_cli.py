"""Check the deterministic public key witness without measuring commands."""

from unittest import TestCase

from ecc_cli import MAX_KEYS, fixture


class EccFixture(TestCase):
    def test_single_rfc_key_expects_one_canonical_public_key_line(self):
        seed, expected = fixture(1)
        self.assertEqual(seed.hex(), "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(expected, b"TXD9G0C2P45BFNABZV9WJS07787E2WQKVAK269DF08D6HXR7A4D0\n")

    def test_batch_checks_distinct_keys_in_order_and_keeps_the_tail(self):
        seeds, expected = fixture(7)
        records = [seeds[offset:offset + 32] for offset in range(0, len(seeds), 32)]
        lines = expected.splitlines()
        self.assertEqual((len(records), len(lines)), (7, 7))
        self.assertEqual((len(set(records)), len(set(lines))), (5, 5))
        self.assertEqual((records[5:], lines[5:]), (records[:2], lines[:2]))

    def test_prepared_work_is_bounded_before_materializing_output(self):
        for invalid in (0, MAX_KEYS + 1, True):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                fixture(invalid)
