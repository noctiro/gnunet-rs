"""Exercise the binary and canonical text witnesses without timing commands."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from base32_cli import FIXTURE_CHUNK, discard_verified_stdout, fixture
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

    def test_verified_stdout_is_dropped_with_its_file_reference(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            verified = root / "verification.stdout"
            timing = root / "hyperfine.stdout"
            stderr = root / "verification.stderr"
            for path in (verified, timing, stderr):
                path.touch()
            rows = [{"stdout": verified.name, "stdout_sha256": "digest", "stderr": stderr.name},
                    {"stdout": timing.name}]
            discard_verified_stdout(root, rows, {verified})
            self.assertFalse(verified.exists())
            self.assertTrue(timing.exists() and stderr.exists())
            self.assertEqual(rows, [{"stdout_sha256": "digest", "stderr": stderr.name}, {"stdout": timing.name}])
