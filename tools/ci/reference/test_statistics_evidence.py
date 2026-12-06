"""Exercise partial captures and the release gate without building or running GNUnet."""
import argparse
from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import statistics_evidence as evidence


class Evidence(unittest.TestCase):
    def capture(self, *, pinned=None, client=True, service=True, fail=(), pending=(), rejected_slot=None):
        calls = []
        with TemporaryDirectory() as directory:
            root = Path(directory)
            args = argparse.Namespace(evidence_root=root, output=root / "ci", rust_build=root / "rust",
                                      rust_service=root / "service" if service else None,
                                      rust_statistics=root / "client" if client else None,
                                      pinned=pinned)
            refs = {"published": root / "archive-receipt"}
            if pinned:
                refs["pinned"] = pinned[0]

            def command(argv, **options):
                argv = list(map(os.fspath, argv))
                self.assertEqual(options["cwd"], evidence.TOOLS.parent)
                calls.append(argv)
                if fail and all(word in argv for word in fail):
                    return subprocess.CompletedProcess(argv, 1)
                if Path(argv[2]).name == "release.py":
                    self.assertNotIn("GNUNET_REFERENCE_SOURCE", options["env"])
                    if pinned:
                        self.assertEqual(argv[argv.index("--reference-source") + 1], str(pinned[1]))
                    else:
                        self.assertNotIn("--reference-source", argv)
                    bundles = [argv[i + 1] for i, arg in enumerate(argv) if arg == "--evidence-bundle"]
                    if rejected_slot is not None and any(Path(path).parts[-3:] == rejected_slot for path in bundles):
                        return subprocess.CompletedProcess(argv, 1)
                    if options["stdout"] != subprocess.DEVNULL:
                        json.dump({"pending_evidence_slots": pending}, options["stdout"])
                elif "--evidence-root" in argv:
                    output = Path(argv[argv.index("--output") + 1])
                    self.assertFalse(output.is_relative_to(args.output / output.parts[-3]))
                    output.mkdir(parents=True)
                    (output / "index.json").write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(argv, 0)

            with patch.dict(os.environ, GNUNET_REFERENCE_SOURCE="wrong"), patch.object(
                evidence.subprocess, "run", side_effect=command
            ), redirect_stderr(StringIO()):
                result = evidence.collect(args, refs)
            self.published = {path.parent.parts[-3:] for path in args.output.glob("statistics-*-evidence/*/*/index.json")}
        return result, calls

    def test_all_ready_origins_and_gate_scope(self):
        pinned = (Path("git-receipt"), Path("git-source"))
        ok, calls = self.capture(pinned=pinned)
        self.assertTrue(ok)
        listener_calls = [argv for argv in calls if Path(argv[2]).name == "statistics_runtime.py"]
        combinations = []
        for argv in listener_calls:
            direction = argv[argv.index("--direction") + 1]
            origin = argv[argv.index("--expect-origin") + 1]
            reference = Path(argv[argv.index("--reference") + 1])
            output = Path(argv[argv.index("--output") + 1])
            self.assertEqual(reference.name, {"published": "archive-receipt", "pinned": "git-receipt"}[origin])
            self.assertEqual(output.parts[-4:], ("gnunet-statistics-runs", origin, "listeners", direction))
            flag, name = {"C-to-Rust": ("--rust-service", "service"),
                          "Rust-to-C": ("--rust-statistics", "client")}[direction]
            self.assertEqual([arg for arg in argv if arg.startswith("--rust-")], [flag])
            self.assertEqual(Path(argv[argv.index(flag) + 1]).name, name)
            combinations.append((origin, direction))
        self.assertCountEqual(combinations, [(origin, direction) for origin in ("pinned", "published")
                                             for direction in ("C-to-Rust", "Rust-to-C")])
        assemblies = [argv for argv in calls if "--evidence-root" in argv]
        self.assertEqual(len(assemblies), 8)
        slots = []
        for argv in assemblies:
            output = Path(argv[argv.index("--output") + 1])
            kind, origin, direction = output.parts[-3:]
            slots.append((kind, origin, direction))
            self.assertEqual("--reference-source" in argv, origin == "pinned")
            self.assertFalse(any("listeners" in Path(arg).parts for arg in argv))
            self.assertIn(str(output), calls[-1])
        self.assertCountEqual(slots, [
            (kind, origin, direction)
            for kind in ("statistics-watch-evidence", "statistics-storage-evidence")
            for origin, direction in combinations
        ])
        self.assertEqual(calls[-1].count("--evidence-bundle"), 8)
        slot = {"adapter": evidence.watch.ADAPTER}
        self.assertTrue(self.capture(pending=[slot])[0])  # only the signed package was selected
        self.assertFalse(self.capture(pinned=pinned, pending=[slot])[0])
        self.assertFalse(self.capture(pending=[dict(slot, published_release="release")])[0])

    def test_one_failed_watch_keeps_independent_receipts_but_fails(self):
        ok, calls = self.capture(fail=("--watch-initial", evidence.watch.FORWARD.direction))
        self.assertFalse(ok)
        assembled = next(argv for argv in calls if "assemble" in argv)
        self.assertEqual(assembled.count("--capture"), 1)
        self.assertIn(evidence.watch.REVERSE.direction, assembled)
        self.assertEqual(sum("--storage-interchange" in argv for argv in calls), 2)
        self.assertEqual(calls[-1].count("--evidence-bundle"), 3)

    def test_one_refused_receipt_keeps_other_slots_and_fails(self):
        pinned = (Path("git-receipt"), Path("git-source"))
        ok, calls = self.capture(pinned=pinned, fail=("assemble", "--reference-source", "C-to-Rust"))
        self.assertFalse(ok)
        self.assertEqual(sum("--watch-initial" in argv for argv in calls), 4)
        self.assertEqual(calls[-1].count("--evidence-bundle"), 7)
        self.assertFalse(any(Path(arg).parts[-3:] == ("statistics-watch-evidence", "pinned", "C-to-Rust")
                             for arg in calls[-1]))
        self.assertTrue(any(Path(arg).parts[-3:] == ("statistics-watch-evidence", "published", "C-to-Rust")
                            for arg in calls[-1]))

    def test_a_bundle_rejected_by_the_gate_never_reaches_the_upload_directory(self):
        rejected = ("statistics-watch-evidence", "published", "C-to-Rust")
        ok, calls = self.capture(rejected_slot=rejected)
        self.assertFalse(ok)
        self.assertNotIn(rejected, self.published)
        self.assertEqual(len(self.published), 3)
        self.assertEqual(calls[-1].count("--evidence-bundle"), len(self.published))

    def test_missing_actor_runs_the_other_direction(self):
        for missing, remaining in [("client", "C-to-Rust"), ("service", "Rust-to-C")]:
            with self.subTest(missing=missing):
                ok, calls = self.capture(**{missing: False})
                self.assertFalse(ok)
                for flag in ("--direction", "--watch-initial"):
                    self.assertEqual([argv[argv.index(flag) + 1] for argv in calls if flag in argv], [remaining])
                self.assertEqual(any("--storage-interchange" in argv for argv in calls), missing == "client")

    def test_listener_failure_fails_the_job_without_discarding_other_results(self):
        ok, calls = self.capture(fail=("--direction", "C-to-Rust"))
        self.assertFalse(ok)
        self.assertTrue(any("--direction" in argv and "Rust-to-C" in argv for argv in calls))
        self.assertEqual(calls[-1].count("--evidence-bundle"), 4)

    def test_gate_runs_even_if_no_bundle_survived(self):
        ok, calls = self.capture(fail=("--expect-origin",))
        self.assertFalse(ok)
        self.assertEqual(calls[-1][-1], "--no-evidence")
        self.assertFalse(self.published)
        self.assertFalse(any("--evidence-root" in argv for argv in calls))
        with self.assertRaises(ValueError):
            evidence.pending_slots({"pending_evidence_slots": {}}, {"pinned"})


if __name__ == "__main__":
    unittest.main()
