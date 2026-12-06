"""Exercise Resolver CI failure boundaries without running the native actors."""

import argparse
from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import resolver_evidence as evidence
from release_evidence import collect_bundles
from test_daemon_suite import comparison_inputs


FLAGS = {
    "forward-hosts": {"--capture-forward-connections"},
    "reverse-ptr": {"--private-dns", "--capture-reverse-connections"},
}


class ResolverEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        comparison, self.owners = comparison_inputs(self.root)
        self.args = argparse.Namespace(evidence_root=self.root, output=self.root / "ci",
                                       rust_build=self.root / "rust", build_logs=comparison.build_logs,
                                       pinned=(self.root / "git-receipt", self.root / "git-source"))
        self.refs = {"pinned": self.args.pinned[0], "published": self.root / "signed-receipt"}
        self.directions = tuple(evidence.RESOLVER_ROLES)
        self.profiles = {profile.name: profile for profile in evidence.CAPTURES}
        self.expected = {(profile, origin, direction) for profile in FLAGS for origin in self.refs
                         for direction in self.directions}
        for direction, role in evidence.RESOLVER_ROLES.items():
            target = evidence.binary_for("resolver", role)
            build = self.args.rust_build / direction
            build.mkdir(parents=True)
            (build / "build-result.json").touch()
            log = target.log(self.args.build_logs)
            row, finish = log.read_text().splitlines()
            row = json.loads(row)
            actor = build / target.name
            Path(row["executable"]).rename(actor)
            row["executable"] = str(actor)
            log.write_text(json.dumps(row) + "\n" + finish + "\n")

    def collect(self, *, fail=None, drift=None):
        calls = []

        def invoke(argv, **options):
            argv = list(map(os.fspath, argv))
            self.assertEqual(options["cwd"], evidence.ROOT)
            self.assertTrue(options["check"])
            if argv[0] == "sh":
                self.assertEqual(Path(argv[1]).name, "with-private-network.sh")
                self.assertEqual(argv[2], "resolver")
                self.assertTrue(Path(argv[3]).is_absolute())
                self.assertTrue(Path(argv[5]).is_absolute())
                self.assertEqual(argv.count("--case"), 1)
                origin = argv[argv.index("--expect-origin") + 1]
                direction = argv[argv.index("--case") + 1]
                role = evidence.RESOLVER_ROLES[direction]
                flag = f"--rust-{role}"
                self.assertEqual([arg for arg in argv if arg.startswith("--rust-")], [flag])
                self.assertEqual(Path(argv[argv.index(flag) + 1]).parent, self.args.rust_build / direction)
                self.assertEqual(Path(argv[argv.index("--reference") + 1]), self.refs[origin])
                output = Path(argv[argv.index("--output") + 1])
                profile, = (name for name, flags in FLAGS.items() if flags <= set(argv))
                self.assertEqual(set().union(*FLAGS.values()) & set(argv), FLAGS[profile])
                self.assertEqual(output, self.root / self.profiles[profile].run_directory / origin / direction)
                key = profile, origin, direction
                calls.append(("capture", *key))
                if fail == ("capture", *key):
                    logs = output / direction / profile
                    logs.mkdir(parents=True)
                    (logs / "01-resolver-service.stdout").write_bytes(b"ready\n")
                    (logs / "02-lookup-ipv4.stderr").write_bytes(b"failed\n")
                    (logs / "mapped-image").write_bytes(b"image")
                    raise subprocess.CalledProcessError(1, argv)
                output.mkdir(parents=True)
                (output / "result.json").write_text(json.dumps(key))
            elif "assemble" in argv:
                self.assertNotIn("GNUNET_REFERENCE_SOURCE", options["env"])
                origin = "pinned" if "--reference-source" in argv else "published"
                if origin == "pinned":
                    self.assertEqual(Path(argv[argv.index("--reference-source") + 1]), self.args.pinned[1])
                self.assertEqual(argv.count("--run"), 1)
                run = Path(argv[argv.index("--run") + 1])
                key = profile, captured_origin, direction = tuple(json.loads(run.read_text()))
                self.assertEqual(captured_origin, origin)
                self.assertEqual(argv[argv.index("--profile") + 1], profile)
                self.assertEqual(Path(argv[argv.index("--rust-build") + 1]), self.args.rust_build)
                bundle = Path(argv[argv.index("--output") + 1])
                calls.append(("assemble", *key))
                if fail == ("assemble", *key):
                    raise subprocess.CalledProcessError(1, argv)
                bundle.mkdir()
                (bundle / "index.json").write_text(json.dumps(key))
            else:
                self.assertEqual(Path(argv[2]).name, "release.py")
                self.assertNotIn("GNUNET_REFERENCE_SOURCE", options["env"])
                self.assertIn("--independent-bundles", argv)
                self.assertEqual(options["stdout"], subprocess.PIPE)
                origin = "pinned" if "--reference-source" in argv else "published"
                bundle = Path(argv[argv.index("--evidence-bundle") + 1])
                key = profile, captured_origin, direction = tuple(json.loads((bundle / "index.json").read_text()))
                self.assertEqual(captured_origin, origin)
                calls.append(("gate", *key))
                self.assertFalse((self.args.output / f"resolver-{profile}" / "bundles" / origin / direction).exists())
                if fail == ("gate", *key):
                    raise subprocess.CalledProcessError(1, argv)
                spec = self.profiles["forward-hosts" if drift == key else profile].slot(direction)
                slot = {"adapter": spec.adapter, "profile": spec.profile, "case": spec.case, "direction": direction}
                if origin == "published":
                    slot["published_release"] = "signed-version"
                report = {"verified_evidence_slots": [slot], "integrity_checked_receipts": 1,
                          "reference_source_checked": origin == "pinned"}
                return subprocess.CompletedProcess(argv, 0, json.dumps([{
                    "bundle": str(bundle), "report": report,
                }]).encode())
            return subprocess.CompletedProcess(argv, 0)

        with (patch.dict(os.environ, GNUNET_REFERENCE_SOURCE="unrelated"),
              patch.object(evidence, "workspace_targets", return_value=self.owners),
              patch.object(evidence.subprocess, "run", side_effect=invoke), redirect_stderr(StringIO())):
            result = evidence.collect(self.args, self.refs)
        bundles = {tuple(json.loads(index.read_text()))
                   for index in self.args.output.glob("*/bundles/*/*/index.json")}
        self.assertFalse(list(self.args.output.glob("*/.stage-*")))
        return result, calls, bundles

    def test_each_profile_origin_and_direction_has_its_own_gate(self):
        ok, calls, bundles = self.collect()
        self.assertTrue(ok)
        self.assertEqual(bundles, self.expected)
        self.assertCountEqual([call[1:] for call in calls if call[0] == "gate"], self.expected)

    def test_failed_reverse_capture_keeps_forward_and_the_opposite_direction(self):
        first, second = self.directions
        failing = "reverse-ptr", "pinned", first
        ok, calls, bundles = self.collect(fail=("capture", *failing))
        self.assertFalse(ok)
        self.assertEqual(bundles, self.expected - {failing})
        self.assertIn(("gate", "reverse-ptr", "pinned", second), calls)
        diagnostics = self.args.output / "resolver-reverse-ptr" / "reports" / "pinned" / first
        self.assertEqual(json.loads((diagnostics / "result.json").read_text())["status"], "failed")
        logs = diagnostics / first / "reverse-ptr"
        self.assertEqual({path.name: path.read_bytes() for path in logs.iterdir()},
                         {"01-resolver-service.stdout": b"ready\n", "02-lookup-ipv4.stderr": b"failed\n"})

    def test_missing_actor_cannot_be_replaced_by_an_unreviewed_executable(self):
        first, second = self.directions
        (self.args.rust_build / first / "build-result.json").unlink()
        ok, calls, bundles = self.collect()
        self.assertFalse(ok)
        expected = {key for key in self.expected if key[-1] == second}
        self.assertEqual(bundles, expected)
        self.assertCountEqual([call[1:] for call in calls if call[0] == "capture"], expected)

    def test_assembly_refusal_keeps_the_other_direction_of_the_same_origin(self):
        failing = "forward-hosts", "pinned", self.directions[0]
        ok, calls, bundles = self.collect(fail=("assemble", *failing))
        self.assertFalse(ok)
        self.assertEqual(bundles, self.expected - {failing})
        self.assertNotIn(("gate", *failing), calls)

    def test_gate_refusal_keeps_the_other_direction_of_the_same_origin(self):
        failing = "reverse-ptr", "pinned", self.directions[0]
        ok, calls, bundles = self.collect(fail=("gate", *failing))
        self.assertFalse(ok)
        self.assertEqual(bundles, self.expected - {failing})
        self.assertCountEqual([call[1:] for call in calls if call[0] == "gate"], self.expected)

    def test_zero_exit_without_slot_coverage_does_not_publish_the_staged_bundle(self):
        failing = "reverse-ptr", "published", self.directions[0]
        ok, _, bundles = self.collect(drift=failing)
        self.assertFalse(ok)
        self.assertEqual(bundles, self.expected - {failing})
        downloads = self.root / "downloads"
        downloads.mkdir()
        for profile in FLAGS:
            (self.args.output / f"resolver-{profile}" / "bundles").rename(downloads / f"resolver-{profile}-release-evidence")
        self.assertEqual({tuple(json.loads((bundle / "index.json").read_text()))
                          for bundle in collect_bundles(downloads)}, bundles)


if __name__ == "__main__":
    unittest.main()
