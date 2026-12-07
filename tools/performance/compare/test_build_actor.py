"""Exercise build bindings and stale actor rejection without compiling."""

from dataclasses import replace
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_actor
import inputs


class ActorBuildTests(unittest.TestCase):
    package = "gnunet-service-example"
    source = {"revision": "a" * 40, "dirty": True, "files": {"Cargo.lock": "a" * 64},
              "uncommitted_sha256": "b" * 64}

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.manifest = f"apps/{self.package}/Cargo.toml"
        manifest = self.root / self.manifest
        manifest.parent.mkdir(parents=True)
        manifest.write_text("[package]\n", encoding="utf-8")
        self.binary = self.root / self.package
        self.receipt = self.root / "build" / "actor.json"
        self.log = inputs.cargo_log_path(self.receipt)
        self.output = self.root / "results"
        self.output.mkdir()
        self.reference = self.root / "reference-build.json"
        self.reference.write_bytes(b"reference receipt")
        self.host = {"system": platform.system(), "machine": platform.machine()}
        self.reference_build = SimpleNamespace(
            receipt={"host": self.host, "kind": "reference", "build_type": "release", "commands": [
                {"name": "meson-setup", "argv": ["meson", "setup", "--buildtype=release"]},
            ]}, raw=self.reference.read_bytes(),
            receipt_identity=lambda: {"sha256": inputs.sha256(self.reference)},
            digests={}, executables={}, statistics={}, upstream={},
            receipt_unchanged=lambda: True, source_unchanged=lambda: True, artifacts_unchanged=lambda: True,
        )

    def fake_compile(self, argv, *, cwd, stdout, check):
        self.assertIn("--locked", argv)
        self.assertIn("--release", argv)
        self.assertEqual(argv[argv.index("--manifest-path") + 1], self.manifest)
        self.assertEqual(argv[argv.index("--bin") + 1], self.package)
        self.assertTrue(check)
        self.assertEqual(cwd, self.root)
        self.binary.write_bytes(b"original actor")
        self.binary.chmod(0o700)
        for row in (
            {"reason": "compiler-artifact", "manifest_path": str(self.root / self.manifest),
             "target": {"kind": ["bin"], "name": self.package}, "profile": {"opt_level": "3", "test": False},
             "executable": str(self.binary)},
            {"reason": "build-finished", "success": True},
        ):
            stdout.write(json.dumps(row).encode() + b"\n")

    def build(self):
        args = build_actor.arguments(["--output", str(self.receipt), "--app", self.package,
                                      "--no-default-features", "--features", "sqlite", "--jobs", "1"])
        with (patch.object(build_actor, "ROOT", self.root), patch.object(build_actor, "tool_version", return_value="v1"),
              patch.object(build_actor, "workspace_source", return_value=self.source),
              patch.object(build_actor.subprocess, "run", side_effect=self.fake_compile)):
            self.assertEqual(build_actor.build(args), self.receipt)

    def bind(self, *, output=None, source=source):
        report = {}
        with (patch.object(inputs, "ROOT", self.root), patch.object(inputs, "workspace_source", return_value=source),
              patch.object(inputs.ReferenceBuild, "load", return_value=self.reference_build)):
            actor = inputs.Inputs.load(self.reference, "statistics", output or self.output, report,
                                       targets={"rust_service": ("bin", self.package, self.manifest)},
                                       receipts={"rust_service": self.receipt})
        return actor, report

    def test_profiles_share_the_original_build_records(self):
        self.build()
        for profile in ("small", "large"):
            output = self.output / profile
            output.mkdir()
            actor, report = self.bind(output=output)
            self.assertEqual(actor.programs["rust_service"], self.binary)
            self.assertEqual(report["rust_source"], self.source)
            self.assertEqual(report["reference_build"]["build_type"], "release")
            self.assertEqual(report["reference_build"]["receipt"], self.reference.name)
            self.assertEqual(report["rust_build"]["rust_service"],
                             {"receipt": self.receipt.name, "sha256": inputs.sha256(self.receipt)})
            self.assertEqual(list(output.iterdir()), [])
        receipt = json.loads(self.receipt.read_bytes())
        self.assertIn("--no-default-features", receipt["argv"])
        self.assertIn("sqlite", receipt["argv"])

    def test_rejects_a_later_build_overwriting_the_same_executable(self):
        self.build()
        self.binary.write_bytes(b"a different build now occupies the same path")
        with self.assertRaisesRegex(ValueError, "input changed.*gnunet-service-example"):
            self.bind()

    def test_rejects_an_unbound_log_or_checkout(self):
        self.build()
        with self.assertRaisesRegex(ValueError, "different host or Rust source"):
            self.bind(source=self.source | {"uncommitted_sha256": "c" * 64})
        self.log.write_bytes(self.log.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "Cargo log does not match"):
            self.bind()

    def test_checks_source_again_after_timed_work(self):
        self.build()
        actor, _ = self.bind()
        changed = self.source | {"uncommitted_sha256": "d" * 64}
        with (patch.object(inputs, "workspace_source", return_value=changed),
              self.assertRaisesRegex(ValueError, "source inputs changed during the benchmark")):
            actor.verify()

    def test_checks_the_original_log_again_after_timed_work(self):
        self.build()
        actor, _ = self.bind()
        self.log.write_bytes(self.log.read_bytes() + b"\n")
        with (patch.object(inputs, "workspace_source", return_value=self.source),
              self.assertRaisesRegex(ValueError, "input changed.*actor.cargo.jsonl")):
            actor.verify()


class ReferenceActorsTests(unittest.TestCase):
    def setUp(self):
        self.receipt = Path("/build/result.json")
        self.datastore = inputs.ReferenceBuild(
            self.receipt, b"reference", {}, {}, "datastore", {"LTDL_LIBRARY_PATH": "/lib/plugins"},
            {"service": Path("/libexec/datastore")}, {}, {Path("/libexec/datastore"): "a"},
            (Path("/lib/plugins/sqlite"),))
        self.fs = replace(self.datastore, profile="fs_scan_benchmark", environment={},
                          executables={"publish": Path("/bin/publish")},
                          digests={Path("/bin/publish"): "b"}, plugins=())

    def test_combines_disjoint_roles_without_losing_loader_or_plugin_inputs(self):
        with patch.object(inputs.ReferenceBuild, "load", side_effect=(self.datastore, self.fs)):
            build = inputs.reference_actors(self.receipt, "datastore", ("fs_scan_benchmark",))
        self.assertEqual(set(build.executables), {"service", "publish"})
        self.assertEqual(build.digests, self.datastore.digests | self.fs.digests)
        self.assertEqual(build.environment, self.datastore.environment)
        self.assertEqual(build.plugins, self.datastore.plugins)

    def test_rejects_roles_sharing_a_name_with_different_executables(self):
        conflicting = replace(self.fs, executables={"service": Path("/libexec/fs")})
        with (patch.object(inputs.ReferenceBuild, "load", side_effect=(self.datastore, conflicting)),
              self.assertRaisesRegex(ValueError, "conflicting executables")):
            inputs.reference_actors(self.receipt, "datastore", ("fs_scan_benchmark",))


class WorkspaceSourceTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.tracked = self.root / "lib.rs"
        self.untracked = self.root / "new source\tfile.rs"
        self.tracked.write_bytes(b"fn a() {}\n")
        (self.root / "Cargo.lock").write_bytes(b"version = 4\n")
        (self.root / ".gitignore").write_bytes(b"/target/\n")
        self.git("init", "--quiet")
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "benchmark inputs")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=Benchmark", "-c", "user.email=benchmark@example.test",
                        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                       cwd=self.root, check=True)

    def source(self):
        with patch.object(build_actor, "ROOT", self.root):
            return build_actor.workspace_source()

    def test_detects_edits_while_checkout_stays_dirty(self):
        clean = self.source()
        self.assertFalse(clean["dirty"])
        self.assertNotIn("uncommitted_sha256", clean)
        self.tracked.write_bytes(b"fn b() {}\n")
        modified = self.source()
        self.tracked.write_bytes(b"fn c() {}\n")
        self.assertNotEqual(modified["uncommitted_sha256"], self.source()["uncommitted_sha256"])
        self.untracked.write_bytes(b"fn d() {}\n")
        added = self.source()
        self.untracked.write_bytes(b"fn e() {}\n")
        self.assertNotEqual(added["uncommitted_sha256"], self.source()["uncommitted_sha256"])

    def test_staged_snapshot_and_ignored_build_outputs(self):
        self.tracked.write_bytes(b"fn b() {}\n")
        self.git("add", "--", self.tracked.name)
        self.tracked.write_bytes(b"fn c() {}\n")
        first = self.source()
        target = self.root / "target"
        target.mkdir()
        (target / "result.json").write_bytes(b"generated result")
        self.assertEqual(first, self.source())
        self.tracked.write_bytes(b"fn d() {}\n")
        self.git("add", "--", self.tracked.name)
        self.tracked.write_bytes(b"fn c() {}\n")
        self.assertNotEqual(first["uncommitted_sha256"], self.source()["uncommitted_sha256"])


if __name__ == "__main__":
    unittest.main()
