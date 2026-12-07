"""Check native comparison scheduling without building or launching services."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import native_daemons as native


class NativeComparisons(unittest.TestCase):
    def qualify(self, *, published=True, missing=(), fail=(), omit=(), incomplete_pils=False):
        calls = []
        with TemporaryDirectory() as directory:
            output = Path(directory).resolve() / "report"
            built = {}

            def build_actor(actor, _directory, target, host, _jobs):
                self.assertEqual(host, "aarch64-apple-darwin")
                calls.append(("rust", actor.binary))
                if actor.binary in missing:
                    return None
                target.mkdir(exist_ok=True)
                binary = target / actor.binary
                binary.write_bytes(actor.binary.encode())
                built[actor.binary] = native.file_ref(binary)
                return built[actor.binary]

            def official_build(origin, _work, directory, _deps, _tools, _jobs):
                calls.append(("official", origin))
                if origin in missing:
                    return None
                directory.mkdir()
                receipt = directory / "build-result.json"
                receipt.write_text(origin, encoding="utf-8")
                return receipt

            def invoke(log, argv, *, cwd=native.ROOT):
                if argv == ["rustc", "-vV"]:
                    log.write_text("host: aarch64-apple-darwin\n", encoding="utf-8")
                    return True
                tool = Path(argv[2]).name
                if tool == "bootstrap_dependencies.py":
                    return True
                self.assertNotEqual(cwd, native.ROOT)
                self.assertTrue(cwd.is_dir())
                origin = argv[argv.index("--expect-origin") + 1]
                if tool == "statistics_runtime.py":
                    direction = argv[argv.index("--direction") + 1]
                    name = f"statistics-{direction}"
                else:
                    self.assertEqual(tool, "pils_daemons.py")
                    self.assertNotIn("--direction", argv)
                    name = "pils"
                    direction = None
                key = origin, name
                calls.append(key)
                result = Path(argv[argv.index("--output") + 1])
                self.assertEqual(result, cwd / "comparisons" / origin / name)
                if key == fail:
                    log.write_text("comparison failed", encoding="utf-8")
                    result.mkdir(parents=True)
                    (result / "service.conf").touch()
                    (result / "gnunet-statistics").touch()
                    (result / "result.json").touch()
                    return False
                if key == omit:
                    return True
                case = next(case for case in native.CASES if case.name == name)
                for role, actor in case.actors.items():
                    flag = "--" + role.replace("_", "-")
                    self.assertEqual(argv[argv.index(flag) + 1], built[actor.binary]["path"])
                result.mkdir(parents=True)
                reference = argv[argv.index("--reference") + 1]
                receipt = {"kind": case.kind, "status": "passed",
                           "reference_build_kind": native.BUILD_ORIGINS[origin],
                           "reference_receipt_sha256": native.file_ref(reference)["sha256"],
                           "source_revision": "revision",
                           "upstream": ({"tag": native.TAG, "revision": native.REVISION} if origin == "pinned"
                                        else {"version": native.published_target().version}),
                           "participants": {role: built[actor.binary] for role, actor in case.actors.items()}}
                if direction is not None:
                    receipt["direction"] = direction
                else:
                    receipt["directions"] = {"C-to-Rust": {"status": "passed"}, "Rust-to-C": {"status": "passed"}}
                    if incomplete_pils and origin == "pinned":
                        receipt["directions"].pop("Rust-to-C")
                (result / "result.json").write_text(json.dumps(receipt), encoding="utf-8")
                return True

            with (patch.object(native.platform, "system", return_value="Darwin"),
                  patch.object(native.platform, "machine", return_value="arm64"),
                  patch.object(native.subprocess, "check_output", return_value="revision\n"),
                  patch.object(native, "build_actor", side_effect=build_actor),
                  patch.object(native, "official_build", side_effect=official_build),
                  patch.object(native, "invoke", side_effect=invoke)):
                success = native.qualify(output, include_published=published,
                                         host_target="aarch64-apple-darwin", jobs=1)
            if fail:
                diagnostics = output / fail[0] / fail[1]
                self.assertEqual({path.name for path in diagnostics.iterdir()}, {"service.conf", "result.json"})
                self.assertTrue(diagnostics.with_suffix(".log").is_file())
                self.assertFalse((output / fail[0] / "pils").exists())
            return success, calls, json.loads((output / "result.json").read_text(encoding="utf-8"))

    def test_one_failed_comparison_does_not_hide_other_runs(self):
        success, calls, report = self.qualify(fail=("pinned", "statistics-C-to-Rust"))
        report = report["comparisons"]
        self.assertFalse(success)
        self.assertEqual(calls[-6:], [(origin, name) for origin in ("pinned", "published")
                                     for name in ("statistics-C-to-Rust", "statistics-Rust-to-C", "pils")])
        self.assertEqual(report["pinned"]["statistics-C-to-Rust"]["status"], "failed")
        self.assertEqual(report["pinned"]["statistics-Rust-to-C"]["status"], "passed")
        self.assertEqual(report["published"]["statistics-C-to-Rust"]["status"], "passed")

    def test_missing_builds_only_prevent_matching_comparisons(self):
        success, calls, report = self.qualify(missing=("published", "gnunet-statistics", "pils-client"))
        report = report["comparisons"]
        self.assertFalse(success)
        self.assertEqual(calls[-1], ("pinned", "statistics-C-to-Rust"))
        for name in ("statistics-Rust-to-C", "pils"):
            self.assertEqual(report["pinned"][name], {"status": "not-run", "missing": "Rust build"})
            self.assertEqual(report["published"][name], {"status": "not-run", "missing": "official build"})

    def test_compare_published_is_optional(self):
        success, calls, report = self.qualify(published=False)
        self.assertTrue(success)
        self.assertNotIn(("official", "published"), calls)
        self.assertEqual(set(report["comparisons"]), {"pinned"})
        self.assertEqual(set(report["reference"]), {"pinned"})
        self.assertEqual(report["rust_target"], "aarch64-apple-darwin")
        self.assertEqual(report["source_revision"], "revision")
        self.assertEqual(report["comparisons"]["pinned"]["pils"],
                         {"status": "passed", "directions": ["C-to-Rust", "Rust-to-C"]})

    def test_successful_exit_without_receipt_fails_the_comparison(self):
        success, _, report = self.qualify(omit=("pinned", "statistics-C-to-Rust"))
        report = report["comparisons"]
        self.assertFalse(success)
        self.assertIn("FileNotFoundError", report["pinned"]["statistics-C-to-Rust"]["failure"])
        self.assertEqual(report["pinned"]["statistics-Rust-to-C"]["status"], "passed")

    def test_pils_requires_both_directions_in_the_same_receipt(self):
        success, _, report = self.qualify(incomplete_pils=True)
        report = report["comparisons"]
        self.assertFalse(success)
        self.assertIn("must pass every selected direction", report["pinned"]["pils"]["failure"])
        self.assertEqual(report["published"]["pils"]["status"], "passed")
