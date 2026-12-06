"""Check what offline publication must prove before accepting a timing sample."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fs_content import (DATA_BLOCK_BYTES, FIXTURE_CHUNK_BYTES, MAX_BYTES, create_fixture,
                        publication_uri, single_block_key)


PATH = Path("/tmp/payload file")
KEY = b"4QZP479A9SKGFNMQ2ZBCYE71YV2QMTVGWTVPB6A10ASVCKXDHB05DKPSC7ZF6E9P9W1VE47394EQY7NXA47Q6R35M7P1MJPGP59D1Z8"
QUERY = b"D54QD1K5XCG5878T6YZ19AM60MQ6FC0YNVK7QY08KK0KM0FJJ3KQWYG112FN5T07KN7J0X35DF6WVBT9B8ZMZ3X2BXJ22X3KFQ6MV2G"
URI = b"gnunet://fs/chk/" + KEY + b"." + QUERY + b".15999"
STDOUT = b"Publishing `/tmp/payload file' done.\nURI is `" + URI + b"'.\n"


class FsContentTests(unittest.TestCase):
    def test_the_complete_canonical_uri_is_bound_to_the_expected_file(self):
        self.assertEqual(publication_uri(BytesIO(STDOUT), PATH, 15999, KEY), URI.decode("ascii"))
        for rejected in (STDOUT + STDOUT, STDOUT[:-1], STDOUT.replace(b"payload", b"another"),
                         STDOUT.replace(b".15999", b".015999"), STDOUT.replace(b".15999", b".15998"),
                         STDOUT.replace(KEY, KEY.lower()), STDOUT.replace(QUERY, QUERY[:-1] + b"H"),
                         STDOUT.replace(KEY, b"5" + KEY[1:])):
            with self.subTest(transcript=rejected), self.assertRaises(ValueError):
                publication_uri(BytesIO(rejected), PATH, 15999, KEY)

    def test_fixture_is_reproducible_with_distinct_leaves_and_a_partial_tail(self):
        with TemporaryDirectory() as tmp:
            first, second, invalid = (Path(tmp) / name for name in ("first", "second", "invalid"))
            size = FIXTURE_CHUNK_BYTES + DATA_BLOCK_BYTES + 1
            self.assertEqual(create_fixture(first, size), create_fixture(second, size))
            with first.open("rb") as stream:
                self.assertNotEqual(stream.read(DATA_BLOCK_BYTES), stream.read(DATA_BLOCK_BYTES))
            self.assertEqual(first.stat().st_size, size)
            self.assertIsNone(single_block_key(first))
            for rejected in (0, MAX_BYTES + 1):
                with self.assertRaises(ValueError):
                    create_fixture(invalid, rejected)
                self.assertFalse(invalid.exists())


if __name__ == "__main__":
    unittest.main()
