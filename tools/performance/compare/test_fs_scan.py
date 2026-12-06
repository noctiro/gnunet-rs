"""Check the FS workload's progress and completion contract without running actors."""
from io import BytesIO
import os
from pathlib import Path
import tempfile
import unittest

from fs_scan import (COUNTED, DIRECTORY, EMPTY_METADATA, FILE, FINISHED, HEADER, METADATA,
                     compare, make_tree, verify_tree)


def frame(kind, body=b""):
    return HEADER.pack(HEADER.size + len(body), kind) + body


class TreeTests(unittest.TestCase):
    root = b"/scan"
    dirs = {root, b"/scan/a", b"/scan/b"}
    files = {b"/scan/a/one", b"/scan/b/two"}
    counted = frame(COUNTED)
    finished = frame(FINISHED)

    @staticmethod
    def progress(directory, name):
        return (frame(DIRECTORY, directory + b"\0") + frame(FILE, directory + b"/" + name + b"\0")
                + frame(DIRECTORY, b"..\0"))

    def counting(self, reverse=False):
        children = (self.progress(b"/scan/a", b"one"), self.progress(b"/scan/b", b"two"))
        return (frame(DIRECTORY, self.root + b"\0") + b"".join(children[::-1] if reverse else children)
                + frame(DIRECTORY, b"..\0"))

    def metadata(self, empty=EMPTY_METADATA):
        return frame(METADATA, b"/scan/a/one\0" + empty) + frame(METADATA, b"/scan/b/two\0" + empty)

    def verify(self, raw):
        return verify_tree(BytesIO(raw), self.root, self.dirs, self.files)

    def test_accepts_either_sibling_order_and_empty_metadata_representation(self):
        for reverse, empty in ((False, EMPTY_METADATA), (True, b"")):
            self.assertTrue(self.verify(self.counting(reverse) + self.counted + self.metadata(empty) + self.finished))

    def test_rejects_missing_nodes_early_completion_and_different_tree(self):
        start = self.counting()
        for invalid in (
                start.replace(b"/scan/a/one", b"/scan/a/two") + self.counted + self.metadata() + self.finished,
                start + self.counted + self.finished,
                self.counted + self.metadata() + self.finished,
                start + self.counted + self.metadata(b"bad") + self.finished,
                start + self.counted + self.metadata() + self.finished + b"extra",
                start + self.counted + self.metadata() + self.finished[:-1]):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    self.verify(invalid)

    def test_fixture_has_bounded_fanout_and_exact_count(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "scan fixture"
            with self.assertRaises(ValueError):
                make_tree(root, 0)
            self.assertFalse(root.exists())
            directories, files = make_tree(root, 33)
            self.assertEqual((len(directories), len(files)), (3, 33))
            self.assertEqual({os.fsencode(path) for path in root.glob("*/*.txt")}, files)

    def test_file_rate_counts_completed_fixture_files_in_each_matched_trial(self):
        def sample(seconds):
            return {"wall_seconds": {"median": seconds}, "cpu_seconds_mean": {"total": seconds},
                    "peak_resident_bytes_median": None, "peak_resident_bytes_max": None}

        rows = [{"results": {"c": sample(c), "rust": sample(rust)}} for c, rust in ((1, 0.5), (4, 2))]
        results = compare(rows, 32)
        self.assertEqual(results["files_per_second"]["paired_rust_over_c"], [2, 2])
        self.assertEqual(results["wall_seconds_median"]["median_rust_over_c"], 0.5)


if __name__ == "__main__":
    unittest.main()
