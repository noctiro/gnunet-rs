"""Exercise the binary and canonical text witnesses without timing commands."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from base32_cli import FIXTURE_CHUNK, fixture
from daemon_compare.base32 import encode


class Base32Fixture(TestCase):
    def test_both_directions_share_identical_payload_across_a_group_boundary(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            binary, text = root / "binary", root / "text"
            size = FIXTURE_CHUNK + 3
            binary_witness, encoded_witness = fixture(binary, size, "encode")
            self.assertEqual((encoded_witness, binary_witness), fixture(text, size, "decode"))
            self.assertTrue(binary_witness.matches(binary))
            self.assertTrue(encoded_witness.matches(text))
            self.assertEqual(text.read_bytes(), encode(binary.read_bytes()))

            bad = root / "changed"
            data = binary.read_bytes()
            bad.write_bytes(data[:-1] + bytes((data[-1] ^ 1,)))
            self.assertFalse(binary_witness.matches(bad))
            bad.write_bytes(data + b"x")
            self.assertFalse(binary_witness.matches(bad))

    def test_reference_has_no_padding_or_newline(self):
        self.assertEqual(encode(b"hello"), b"D1JPRV3F")
        self.assertEqual(encode(b"\xff"), b"ZW")
