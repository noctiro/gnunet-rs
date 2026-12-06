"""Verify that footprint compares like executables from recorded inputs."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from executable_footprint import pairs
from summary import render


def actor(name, size, digest, root="/stage/bin"):
    return {"path": f"{root}/{name}", "file_bytes": size, "sha256": digest * 64}


def report(**overrides):
    return {
        "schema": 2, "status": "passed", "inputs_verified": True,
        "host": {"system": "FreeBSD", "machine": "aarch64"},
        "reference_build": {"build_type": "release"},
        "participants": {
            "c_identity": actor("gnunet-pils", 1024, "a"),
            "rust_client": actor("gnunet-pils", 2048, "b", "/workspace/target/release"),
            "c_transport": actor("gnunet-service-transport", 256, "c"),
            "rust_node": actor("gnunet-node", 1024, "d"),
            "c_statistics": actor("gnunet-service-statistics", 512, "e"),
            "rust_unbound": actor("gnunet-service-statistics", 896, "f"),
        },
        "rust_build": {"rust_client": {}, "rust_node": {}},
    } | overrides


class ExecutableFootprint(unittest.TestCase):
    def test_matches_same_executable_across_roles_without_pairing_whole_deployments(self):
        (pair,) = pairs(report())
        self.assertEqual(pair.name, "gnunet-pils")
        self.assertEqual((pair.c.size, pair.rust.size), (1024, 2048))

    def test_missing_or_ambiguous_identity_does_not_create_a_pair(self):
        original = report()
        c = original["participants"]["c_identity"]
        for duplicate in ({**c, "sha256": "1" * 64}, {**c, "file_bytes": 1025}):
            participants = original["participants"] | {"c_other": duplicate}
            self.assertEqual(list(pairs(report(participants=participants))), [])
        for overrides in (
            {"status": "failed"}, {"inputs_verified": False}, {"input_failure": "file changed"},
            {"reference_build": {"build_type": "debugoptimized"}}, {"rust_build": None},
        ):
            with self.subTest(overrides=overrides):
                self.assertEqual(list(pairs(report(**overrides))), [])

    def test_repeated_cases_share_a_row_and_different_builds_remain_visible(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            original = report()

            def write(name, data):
                target = root / name
                target.mkdir()
                (target / "result.json").write_text(json.dumps(data), encoding="utf-8")
                return target

            first = write("case-a", original)
            second = write("case-b", original) / "result.json"
            changed = original["participants"] | {"rust_client": actor("gnunet-pils", 3072, "e")}
            third = write("case-c", report(participants=changed))
            hidden = write("failed", report(status="failed"))
            text = render((first, second, third, hidden, root / "missing"))
            self.assertEqual(text.count("| `gnunet-pils`"), 2)
            self.assertIn("FreeBSD / aarch64 | 1,024 | 2,048 | 2×", text)
            self.assertIn("FreeBSD / aarch64 | 1,024 | 3,072 | 3×", text)
            self.assertNotIn("Executable footprint", render((hidden,)))
