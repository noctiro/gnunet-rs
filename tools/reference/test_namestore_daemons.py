"""Check NAMESTORE record output and the retained database identity."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from daemon_compare.namestore_contract import exact_recordlines
from daemon_compare.sqlite_witness import MAGIC, database_open_by, database_witness

FIRST = b"first.comparison:\n  A 3600000000 [r] 192.0.2.51\n"
SECOND = b"second.comparison:\n  A 3600000000 [r] 192.0.2.52\n"


class RecordlineObservations(unittest.TestCase):
    def test_valid_results_allow_database_iteration_order(self):
        for stdout in (FIRST + SECOND, SECOND + FIRST):
            self.assertTrue(exact_recordlines(stdout, ("first", "second")))
        self.assertTrue(exact_recordlines(SECOND, ("second",)))
        self.assertTrue(exact_recordlines(b"", ()))

    def test_different_record_values_owners_flags_and_expiry_are_rejected(self):
        for old, new in (
            (b"192.0.2.51", b"192.0.2.52"),
            (b"comparison:", b"another:"),
            (b" [r] ", b" [pr] "),
            (b"3600000000", b"3600000001"),
        ):
            with self.subTest(old=old):
                self.assertFalse(exact_recordlines(FIRST.replace(old, new) + SECOND, ("first", "second")))

    def test_truncated_duplicate_and_stale_results_are_rejected(self):
        self.assertFalse(exact_recordlines(SECOND[:-1], ("second",)))
        self.assertFalse(exact_recordlines(SECOND + SECOND, ("second",)))
        self.assertFalse(exact_recordlines(FIRST + SECOND, ("second",)))
        self.assertFalse(exact_recordlines(SECOND, ()))


class DatabaseIdentity(unittest.TestCase):
    def test_replacing_the_database_path_changes_the_held_identity(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            database = directory / "database"
            database.write_bytes(MAGIC)
            with database_witness(database) as original:
                database.unlink()
                database.write_bytes(MAGIC)
                with database_witness(database) as replacement:
                    self.assertEqual(original["path"], replacement["path"])
                    self.assertNotEqual(original["inode"], replacement["inode"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux process descriptors")
    def test_only_the_live_child_holding_the_original_file_is_a_match(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            database = directory / "database"
            database.write_bytes(MAGIC)
            source = ("import sys; stream = open(sys.argv[1], 'rb'); "
                      "print('opened', flush=True); sys.stdin.read(); stream.close()")
            with subprocess.Popen([sys.executable, "-c", source, database],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                self.assertEqual(child.stdout.readline(), b"opened\n")
                with database_witness(database) as original:
                    self.assertTrue(database_open_by(child, original))
                    database.unlink()
                    database.write_bytes(MAGIC)
                    with database_witness(database) as replacement:
                        self.assertFalse(database_open_by(child, replacement))
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=5), 0)
                    self.assertFalse(database_open_by(child, original))


if __name__ == "__main__":
    unittest.main()
