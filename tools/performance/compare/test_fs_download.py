"""Check that local FS retrieval earns credit only for the original output."""

from configparser import ConfigParser
from pathlib import Path
import tempfile
import unittest

from fs_download import Source, configure, download_arguments, verify_download


class FsDownloadTests(unittest.TestCase):
    def test_unused_c_clients_have_private_endpoints_even_without_peer_routes(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            config = ConfigParser(strict=False)
            config.read(configure(runtime).path)
            for role in ("peerstore", "core", "dht", "cadet", "identity", "arm"):
                self.assertEqual(config[role]["unixpath"], str(runtime / f"{role}.sock"))
                self.assertEqual(config[role].getint("port"), 0)
                self.assertFalse(config[role].getboolean("start_on_demand"))

    def test_rejects_partial_extended_or_wrong_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = Source.create(root / "source", 1024)
            downloaded = root / "downloaded"
            data = source.path.read_bytes()
            downloaded.write_bytes(data)
            verify_download(downloaded, source)
            for changed in (data[:-1], data + b"x", bytes(1024)):
                with self.subTest(size=len(changed)):
                    downloaded.write_bytes(changed)
                    with self.assertRaisesRegex(ValueError, "original file"):
                        verify_download(downloaded, source)

    def test_rejects_stale_or_redirected_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = Source.create(root / "source", 1024)
            downloaded = root / "downloaded"
            downloaded.symlink_to(source.path)
            with self.assertRaisesRegex(ValueError, "original file"):
                verify_download(downloaded, source)
            with self.assertRaisesRegex(ValueError, "already exists"):
                download_arguments(Path("download"), (), "chk", downloaded)
