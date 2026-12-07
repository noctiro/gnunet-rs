"""Exercise the Android Gradle cache without downloading a distribution."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gradle_distribution import GradleDistribution


class GradleCache(unittest.TestCase):
    def setUp(self):
        self.output = Path(self.enterContext(TemporaryDirectory()))
        self.payload = b"verified distribution bytes"
        self.distribution = GradleDistribution("1.2", hashlib.sha256(self.payload).hexdigest())
        self.archive = self.output / self.distribution.archive_name

    def download(self, payload):
        def write_download(command, **options):
            Path(command[-1]).write_bytes(payload)

        return patch("gradle_distribution.subprocess.run", side_effect=write_download)

    def test_uses_a_verified_cache_without_downloading(self):
        self.archive.write_bytes(self.payload)
        with self.download(b"unexpected response") as curl:
            self.assertEqual(self.distribution.prepare(self.output), self.archive)
        curl.assert_not_called()

    def test_replaces_a_bad_cache_only_after_verifying_the_download(self):
        self.archive.write_bytes(b"bad cached contents")
        with self.download(b"bad response"), self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.distribution.prepare(self.output)
        self.assertEqual(self.archive.read_bytes(), b"bad cached contents")
        self.assertEqual(list(self.output.iterdir()), [self.archive])

        with self.download(self.payload):
            self.assertEqual(self.distribution.prepare(self.output), self.archive)
        self.assertEqual(self.archive.read_bytes(), self.payload)

    def test_cache_does_not_use_or_overwrite_a_symlink_target(self):
        other = self.output / "original.zip"
        other.write_bytes(self.payload)
        self.archive.symlink_to(other)
        with self.download(self.payload) as curl:
            self.distribution.prepare(self.output)
        curl.assert_called_once()
        self.assertFalse(self.archive.is_symlink())
        self.assertEqual(other.read_bytes(), self.payload)
