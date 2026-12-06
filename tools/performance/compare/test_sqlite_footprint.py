from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sqlite_footprint import snapshot


class SQLiteFootprint(unittest.TestCase):
    def test_counts_visible_sqlite_files_and_filesystem_allocation(self):
        with TemporaryDirectory() as directory:
            database = Path(directory) / "store.sqlite"
            with database.open("wb") as stream:
                stream.seek(1024 * 1024)
                stream.write(b"\0")
            wal = database.with_name(database.name + "-wal")
            wal.write_bytes(b"wal")
            shm = database.with_name(database.name + "-shm")
            shm.write_bytes(b"shared memory")
            database.with_name(database.name + ".backup").write_bytes(b"unrelated")

            actual = snapshot(database)
            self.assertEqual(set(actual["files"]), {"database", "wal", "shared_memory"})
            stats = [path.stat() for path in (database, wal, shm)]
            self.assertEqual(actual["sqlite_logical_bytes"], sum(info.st_size for info in stats))
            blocks = [getattr(info, "st_blocks", None) for info in stats]
            expected = None if None in blocks else 512 * sum(blocks)
            self.assertEqual(actual["sqlite_allocated_bytes"], expected)

    def test_rejects_a_nonregular_sidecar(self):
        with TemporaryDirectory() as directory:
            database = Path(directory) / "store.sqlite"
            database.touch()
            database.with_name(database.name + "-journal").mkdir()
            with self.assertRaisesRegex(ValueError, "rollback_journal is not a regular file"):
                snapshot(database)
