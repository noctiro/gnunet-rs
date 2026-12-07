"""Exercise Resolver CI failure boundaries without running the native actors."""

import argparse
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import resolver_evidence as evidence


FLAGS = {
    "forward-hosts": {"--capture-forward-connections"},
    "reverse-ptr": {"--private-dns", "--capture-reverse-connections"},
}


class ResolverEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.args = argparse.Namespace(evidence_root=self.root, output=self.root / "ci",
                                       rust_build=self.root / "rust",
                                       pinned=(self.root / "git-receipt", self.root / "git-source"))
        self.refs = {"pinned": self.args.pinned[0], "published": self.root / "signed-receipt"}
        self.directions = tuple(evidence.resolver.PROFILES)
        self.profiles = {profile.name: profile for profile in evidence.CAPTURES}
        self.expected = {(profile, origin, direction) for profile in FLAGS for origin in self.refs
                         for direction in self.directions}
        self.executables = {}
        for direction, profile in evidence.resolver.PROFILES.items():
            build = self.args.rust_build / direction
            build.mkdir(parents=True)
            actor = self.args.rust_build / "target" / "debug" / profile.program
            actor.parent.mkdir(parents=True, exist_ok=True)
            actor.write_bytes(profile.program.encode())
            actor.chmod(0o700)
            self.executables[direction] = actor
            log = build / "cargo.jsonl"
            row = {"reason": "compiler-artifact", "profile": {"test": False},
                   "target": {"name": profile.program, "kind": ["bin"]},
                   "manifest_path": str(evidence.ROOT / "apps" / profile.program / "Cargo.toml"),
                   "executable": str(actor)}
            log.write_text(json.dumps(row) + '\n{"reason":"build-finished","success":true}\n')
            refs = {name: {"path": str(path), "sha256": evidence.resolver.sha(path.read_bytes())}
                    for name, path in (("binary", actor), ("cargo_log", log))}
            (build / "build-result.json").write_text(json.dumps({"kind": evidence.resolver.BUILD_KIND,
                "schema": evidence.resolver.BUILD_SCHEMA, "exit_code": 0, **refs}))

    def collect(self, *, fail=None):
        captures, results = set(), set()

        def invoke(argv, **options):
            argv = list(map(str, argv))
            self.assertEqual(options["cwd"], evidence.ROOT)
            self.assertTrue(options["check"])
            self.assertEqual(argv[0], "sh")
            self.assertEqual(Path(argv[1]).name, "with-private-network.sh")
            self.assertEqual(argv[2], "resolver")
            origin = argv[argv.index("--expect-origin") + 1]
            direction = argv[argv.index("--case") + 1]
            flag = "--" + evidence.resolver.PROFILES[direction].rust_actor.replace("_", "-")
            self.assertEqual([arg for arg in argv if arg.startswith("--rust-")], [flag])
            self.assertEqual(Path(argv[argv.index(flag) + 1]), self.executables[direction])
            self.assertEqual(Path(argv[argv.index("--reference") + 1]), self.refs[origin])
            output = Path(argv[argv.index("--output") + 1])
            observed_flags = set().union(*FLAGS.values()) & set(argv)
            if self.args.output is None:
                profile, run_directory = "live", evidence.RESOLVER_RUNS
                self.assertEqual(observed_flags, {"--private-dns"})
            else:
                profile, = (name for name, flags in FLAGS.items() if observed_flags == flags)
                run_directory = self.profiles[profile].run_directory
            self.assertEqual(output, self.root / run_directory / origin / direction)
            key = profile, origin, direction
            self.assertNotIn(key, captures)
            captures.add(key)
            if fail == ("capture", *key):
                logs = output / direction / profile
                logs.mkdir(parents=True)
                (logs / "01-resolver-service.stdout").write_bytes(b"ready\n")
                (logs / "02-lookup-ipv4.stderr").write_bytes(b"failed\n")
                raise subprocess.CalledProcessError(1, argv)
            output.mkdir(parents=True)
            (output / "result.json").write_text(json.dumps(key))
            return subprocess.CompletedProcess(argv, 0)

        def record(argv, output, slot, origin, *, evidence_root):
            self.assertEqual(output, self.args.output)
            self.assertEqual(evidence_root, self.root)
            self.assertIn("assemble", argv)
            if origin == "pinned":
                self.assertEqual(argv[argv.index("--reference-source") + 1], self.args.pinned[1])
            else:
                self.assertNotIn("--reference-source", argv)
            run = argv[argv.index("--run") + 1]
            key = profile, captured_origin, direction = tuple(json.loads(run.read_text()))
            self.assertEqual(captured_origin, origin)
            self.assertEqual(argv[argv.index("--profile") + 1], profile)
            self.assertEqual(argv[argv.index("--rust-build") + 1], self.args.rust_build)
            self.assertEqual(slot, self.profiles[profile].slot(direction))
            if fail == ("assemble", *key):
                raise subprocess.CalledProcessError(1, argv)
            self.assertNotIn(key, results)
            results.add(key)

        with (patch.object(evidence.subprocess, "run", side_effect=invoke),
              patch.object(evidence, "record_result", side_effect=record), redirect_stderr(StringIO())):
            result = evidence.collect(self.args, self.refs)
        return result, captures, results

    def test_each_origin_passes_both_profiles_and_directions_to_the_campaign(self):
        ok, captures, results = self.collect()
        self.assertTrue(ok)
        self.assertEqual(captures, self.expected)
        self.assertEqual(results, self.expected)

    def test_live_runs_request_both_lookups_in_one_invocation_per_direction(self):
        self.args.output = None
        for direction in self.directions:
            (self.args.rust_build / direction / "build-result.json").unlink()
        ok, captures, results = self.collect()
        self.assertTrue(ok)
        self.assertEqual(captures, {("live", origin, direction)
                                    for origin in self.refs for direction in self.directions})
        self.assertFalse(results)

    def test_failed_reverse_capture_keeps_forward_and_the_opposite_direction(self):
        first = self.directions[0]
        failing = "reverse-ptr", "pinned", first
        ok, captures, results = self.collect(fail=("capture", *failing))
        self.assertFalse(ok)
        self.assertEqual(captures, self.expected)
        self.assertEqual(results, self.expected - {failing})
        diagnostics = self.root / self.profiles["reverse-ptr"].run_directory / "pinned" / first
        self.assertEqual(json.loads((diagnostics / "result.json").read_text())["status"], "failed")
        logs = diagnostics / first / "reverse-ptr"
        self.assertEqual({path.name: path.read_bytes() for path in logs.iterdir()},
                         {"01-resolver-service.stdout": b"ready\n", "02-lookup-ipv4.stderr": b"failed\n"})

    def test_missing_actor_cannot_be_replaced_by_an_unreviewed_executable(self):
        first, second = self.directions
        (self.args.rust_build / first / "build-result.json").unlink()
        ok, captures, results = self.collect()
        self.assertFalse(ok)
        expected = {key for key in self.expected if key[-1] == second}
        self.assertEqual(captures, expected)
        self.assertEqual(results, expected)

    def test_replaced_actor_or_changed_original_log_is_refused_before_capture(self):
        first, second = self.directions
        self.executables[first].write_bytes(b"other executable")
        with (self.args.rust_build / second / "cargo.jsonl").open("a") as log:
            log.write("\n")
        ok, captures, results = self.collect()
        self.assertFalse(ok)
        self.assertFalse(captures)
        self.assertFalse(results)

    def test_explicit_target_output_is_refused_even_without_a_release_record(self):
        direction = self.directions[0]
        profile = evidence.resolver.PROFILES[direction]
        actor = self.executables[direction]
        explicit = actor.parent.parent / "x86_64-unknown-linux-gnu" / "debug" / actor.name
        explicit.parent.mkdir(parents=True)
        actor.rename(explicit)
        log = self.args.rust_build / direction / "cargo.jsonl"
        log.write_text(log.read_text().replace(json.dumps(str(actor)), json.dumps(str(explicit))))
        with self.assertRaisesRegex(ValueError, "outside the native Cargo output"):
            evidence.load_actor(self.args.rust_build, profile, release_record=False)

    def test_assembly_refusal_keeps_the_other_direction_of_the_same_origin(self):
        failing = "forward-hosts", "pinned", self.directions[0]
        ok, captures, results = self.collect(fail=("assemble", *failing))
        self.assertFalse(ok)
        self.assertEqual(captures, self.expected)
        self.assertEqual(results, self.expected - {failing})


if __name__ == "__main__":
    unittest.main()
