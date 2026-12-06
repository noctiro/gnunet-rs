import io
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference import quiche_provider as quiche


class TestQuicheProvider(unittest.TestCase):
    def setUp(self):
        self.addCleanup((temporary := TemporaryDirectory()).cleanup)
        self.root = Path(temporary.name).resolve()
        archive = self.root / quiche.FILES["archive"]
        self.header = b"/* pinned quiche header */\n"
        self.lock = b"# pinned Cargo.lock\n"
        vcs = json.dumps({"git": {"sha1": quiche.REVISION}, "path_in_vcs": "quiche"}).encode()
        with tarfile.open(archive, "w:gz") as tar:
            for name, body in {".cargo_vcs_info.json": vcs, "Cargo.lock": self.lock,
                               "include/quiche.h": self.header}.items():
                entry = tarfile.TarInfo(f"{quiche.PACKAGE}/{name}")
                entry.size = len(body)
                tar.addfile(entry, io.BytesIO(body))
        self.start_patch(quiche, "ARCHIVE_SHA256", quiche.file_hash(archive))
        self.host = {"system": "Linux", "machine": "x86_64"}
        self.start_patch(quiche, "linux_host", return_value=self.host)
        self.receipt = self.root / quiche.RECEIPT
        for role, data in (("lock", self.lock), ("header", self.header), ("library", b"ELF fixture"),
                           ("pkg_config", quiche.PKG_CONFIG.encode())):
            path = self.root / quiche.FILES[role]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        library = self.root / quiche.FILES["library"]
        library.with_name(quiche.LINKER_NAME).symlink_to(quiche.SONAME)
        self.write_receipt()

    def start_patch(self, target, name, *args, **kwargs):
        patcher = patch.object(target, name, *args, **kwargs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_receipt(self):
        self.receipt.write_text(json.dumps({
            "schema": 1, "kind": quiche.KIND, "status": "passed", "host": self.host,
            "upstream": quiche.upstream(), "soname": quiche.SONAME,
            "files": {name: quiche.file_ref(self.root / path) for name, path in quiche.FILES.items()},
        }), encoding="utf-8")

    def test_staging_copies_the_versioned_runtime_library_and_rejects_collision(self):
        provider = quiche.load_provider(self.receipt)
        destination = self.root / "gnunet"
        destination.mkdir()
        staged = provider.stage(destination)
        library = destination / "lib" / quiche.SONAME
        self.assertEqual(staged, quiche.file_ref(library))
        self.assertEqual(staged["sha256"], quiche.file_hash(provider.library))
        self.assertEqual([library], list(library.parent.iterdir()))
        with self.assertRaises(FileExistsError):
            provider.stage(destination)

    def test_modified_lock_rejected_even_if_receipt_is_rewritten(self):
        (self.root / quiche.FILES["lock"]).write_bytes(b"different dependency graph")
        self.write_receipt()
        with self.assertRaisesRegex(ValueError, "differs from the pinned archive: lock"):
            quiche.load_provider(self.receipt)

    def test_changed_link_alias_rejected(self):
        alias = (self.root / quiche.FILES["library"]).with_name(quiche.LINKER_NAME)
        alias.unlink()
        alias.symlink_to("/usr/lib/libquiche.so")
        with self.assertRaisesRegex(ValueError, "link name"):
            quiche.load_provider(self.receipt)

    def test_staging_cleans_up_a_copy_of_a_modified_binary(self):
        provider = quiche.load_provider(self.receipt)
        provider.library.write_bytes(b"different binary")
        destination = self.root / "gnunet"
        destination.mkdir()
        with self.assertRaisesRegex(ValueError, "changed before it could be staged"):
            provider.stage(destination)
        self.assertEqual([], list((destination / "lib").iterdir()))


if __name__ == "__main__":
    unittest.main()
