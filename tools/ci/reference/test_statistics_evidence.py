"""Exercise STATISTICS capture and result routing without running GNUnet."""

import argparse
from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from release_evidence import GATE
import statistics_evidence as evidence


class Evidence(unittest.TestCase):
    def capture(self, *, pinned=None, client=True, service=True, fail=(), rejected=None, release=True):
        calls, captures, attempted, recorded = [], {}, set(), set()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            args = argparse.Namespace(evidence_root=root, output=root / "ci" if release else None,
                                      rust_build=root / "rust" if release else None,
                                      rust_service=root / "service" if service else None,
                                      rust_statistics=root / "client" if client else None, pinned=pinned)
            refs = {"published": root / "archive-receipt"}
            if pinned:
                refs["pinned"] = pinned[0]

            def command(argv, **options):
                argv = list(map(str, argv))
                self.assertEqual(options["cwd"], evidence.TOOLS.parent)
                self.assertTrue(options["check"])
                calls.append(argv)
                if fail and all(word in argv for word in fail):
                    raise subprocess.CalledProcessError(1, argv)
                output = Path(argv[argv.index("--output") + 1])
                origin, profile, direction = output.relative_to(root / "gnunet-statistics-runs").parts
                self.assertEqual(argv[argv.index("--reference") + 1], str(refs[origin]))
                captures[output / "result.json"] = (profile, origin, direction)
                return subprocess.CompletedProcess(argv, 0)

            def record(argv, output, slot, origin, *, evidence_root):
                self.assertEqual(output, args.output)
                self.assertEqual(evidence_root, root)
                if origin == "pinned":
                    self.assertEqual(argv[argv.index("--reference-source") + 1], pinned[1])
                else:
                    self.assertNotIn("--reference-source", argv)
                if "--capture" in argv:
                    direction, observation, build = argv[argv.index("--capture") + 1:][:3]
                    self.assertEqual(captures[observation], ("watch", origin, direction))
                    self.assertEqual(build, args.rust_build / direction / "build-result.json")
                    self.assertEqual(slot.adapter, evidence.watch.ADAPTER)
                else:
                    observation = argv[argv.index("--run") + 1]
                    self.assertEqual(captures[observation], ("storage", origin, slot.direction))
                    self.assertEqual(argv[argv.index("--rust-build") + 1],
                                     args.rust_build / "C-to-Rust" / "build-result.json")
                    self.assertEqual(slot.adapter, evidence.storage.ADAPTER)
                identity = captures[observation]
                self.assertEqual(slot.direction, identity[2])
                self.assertNotIn(identity, attempted)
                attempted.add(identity)
                if identity == rejected:
                    raise ValueError("invalid capture")
                recorded.add(identity)

            with (patch.object(evidence.subprocess, "run", side_effect=command),
                  patch.object(evidence, "record_result", side_effect=record), redirect_stderr(StringIO())):
                ok = evidence.collect(args, refs)
        return ok, calls, attempted, recorded

    def test_captures_cover_exactly_the_reviewed_statistics_slots(self):
        env = dict(os.environ)
        env.pop("GNUNET_REFERENCE_SOURCE", None)
        report = json.loads(subprocess.check_output([sys.executable, "-B", GATE], env=env))
        watch, storage = evidence.watch, evidence.storage
        planned = {(watch.ADAPTER, profile.profile, profile.case, profile.direction)
                   for profile in watch.PROFILES.values()}
        planned.update((storage.ADAPTER, storage.PROFILE, storage.case(direction), direction)
                       for direction in storage.DIRECTIONS)
        catalog = {(row["adapter"], row["profile"], row["case"], row["direction"], "published_release" in row)
                   for row in report["pending_evidence_slots"] if row["adapter"] in {watch.ADAPTER, storage.ADAPTER}}
        self.assertEqual(catalog, {(*slot, published) for slot in planned for published in (False, True)})

    def test_all_ready_origins_record_both_directions(self):
        pinned = (Path("git-receipt"), Path("git-source"))
        ok, calls, attempted, recorded = self.capture(pinned=pinned)
        self.assertTrue(ok)
        listener_calls = [argv for argv in calls if Path(argv[2]).name == "statistics_runtime.py"]
        combinations = []
        for argv in listener_calls:
            origin = argv[argv.index("--expect-origin") + 1]
            direction = argv[argv.index("--direction") + 1]
            flag, name = {"C-to-Rust": ("--rust-service", "service"),
                          "Rust-to-C": ("--rust-statistics", "client")}[direction]
            self.assertEqual([arg for arg in argv if arg.startswith("--rust-")], [flag])
            self.assertEqual(Path(argv[argv.index(flag) + 1]).name, name)
            combinations.append((origin, direction))
        self.assertCountEqual(combinations, [(origin, direction) for origin in ("pinned", "published")
                                             for direction in ("C-to-Rust", "Rust-to-C")])
        self.assertEqual(recorded, {(profile, origin, direction) for profile in ("watch", "storage")
                                    for origin, direction in combinations})
        self.assertEqual(attempted, recorded)

    def test_live_comparisons_keep_listeners_watch_and_storage_without_image_assembly(self):
        ok, calls, attempted, _ = self.capture(release=False)
        self.assertTrue(ok)
        self.assertFalse(attempted)
        for flag in ("--direction", "--watch-initial", "--storage-interchange"):
            self.assertCountEqual([argv[argv.index(flag) + 1] for argv in calls if flag in argv],
                                  ("C-to-Rust", "Rust-to-C"))
        self.assertTrue(all("--capture-linux-images" not in argv for argv in calls))

    def test_capture_failure_preserves_other_profiles(self):
        ok, _, attempted, recorded = self.capture(fail=("--watch-initial", "C-to-Rust"))
        self.assertFalse(ok)
        self.assertEqual(recorded, {("watch", "published", "Rust-to-C"), ("storage", "published", "C-to-Rust"),
                                    ("storage", "published", "Rust-to-C")})
        self.assertEqual(attempted, recorded)

    def test_invalid_result_does_not_discard_other_results(self):
        rejected = ("watch", "published", "C-to-Rust")
        ok, _, attempted, recorded = self.capture(rejected=rejected)
        self.assertFalse(ok)
        self.assertIn(rejected, attempted)
        self.assertEqual(len(attempted), 4)
        self.assertEqual(recorded, attempted - {rejected})

    def test_missing_actor_runs_the_other_direction(self):
        for missing, remaining in [("client", "C-to-Rust"), ("service", "Rust-to-C")]:
            with self.subTest(missing=missing):
                ok, calls, _, _ = self.capture(**{missing: False})
                self.assertFalse(ok)
                for flag in ("--direction", "--watch-initial"):
                    self.assertEqual([argv[argv.index(flag) + 1] for argv in calls if flag in argv], [remaining])
                self.assertEqual(any("--storage-interchange" in argv for argv in calls), missing == "client")

    def test_listener_failure_does_not_discard_watch_or_storage(self):
        ok, calls, _, recorded = self.capture(fail=("--direction", "C-to-Rust"))
        self.assertFalse(ok)
        self.assertTrue(any("--direction" in argv and "Rust-to-C" in argv for argv in calls))
        self.assertEqual(len(recorded), 4)


if __name__ == "__main__":
    unittest.main()
