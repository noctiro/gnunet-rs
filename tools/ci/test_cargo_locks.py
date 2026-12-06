"""Exercise the POSIX Cargo bootstrap against a temporary Git index and a stub Cargo."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("cargo-locks.sh").resolve()


@unittest.skipUnless(os.name == "posix", "requires a POSIX shell and NUL-delimited xargs")
class CargoLocks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / "repo"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.bin = base / "bin"
        self.bin.mkdir()
        self.tmp = base / "tmp"
        self.tmp.mkdir()
        self.calls = base / "calls"
        self.env = {**os.environ, "TMPDIR": str(self.tmp), "CALLS": str(self.calls),
                    "REAL_GIT": shutil.which("git"), "PATH": f"{self.bin}:{os.environ['PATH']}"}
        self.stub("cargo", """#!/bin/sh
printf '%s\\0' "$@" >> "$CALLS"
[ "$1" = fetch ]
""")
        self.stub("cargo-audit", """#!/bin/sh
printf '%s\\0' "$@" >> "$CALLS"
printf '{"checked":true}\\n'
[ "$1" = audit ] && [ "$6" != Cargo.lock ]
""")

    def stub(self, name, source):
        path = self.bin / name
        path.write_text(source, encoding="utf-8")
        path.chmod(0o755)

    def run_tool(self, *args):
        return subprocess.run(["sh", SCRIPT, *args], cwd=self.root, env=self.env, capture_output=True)

    def test_fetch_and_audit_use_same_tracked_locks_and_preserve_reports_on_error(self):
        locks = ["Cargo.lock", "space and\nnewline/Cargo.lock"]
        for name in [*locks, "untracked/Cargo.lock"]:
            lock = self.root / name
            lock.parent.mkdir(exist_ok=True)
            lock.touch()
            lock.with_name("Cargo.toml").touch()
        subprocess.run(["git", "add", "--", *locks], cwd=self.root, check=True)
        subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@localhost",
                        "commit", "-qm", "fixture"], cwd=self.root, check=True)
        result = self.run_tool("fetch", "--offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.calls.read_bytes().decode().split("\0")[:-1]
        self.assertEqual(args, [arg for lock in locks for arg in
                                ("fetch", "--locked", "--manifest-path", lock.replace("Cargo.lock", "Cargo.toml"),
                                 "--offline")])
        result = self.run_tool("audit", self.root, "target/audit")
        self.assertNotEqual(result.returncode, 0)
        reports = self.root / "target/audit"
        self.assertEqual({p.relative_to(reports).as_posix() for p in reports.rglob("*.json")},
                         {f"{lock}.json" for lock in locks})
        for lock in locks:
            self.assertEqual(json.loads((reports / f"{lock}.json").read_bytes()), {"checked": True})
        self.assertEqual((reports / "database-revision.txt").read_bytes(),
                         subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root))

    def test_root_lock_must_be_tracked_even_if_independent_workspaces_exist(self):
        for directory in (self.root, self.root / "nested"):
            directory.mkdir(exist_ok=True)
            (directory / "Cargo.lock").touch()
            (directory / "Cargo.toml").touch()
        subprocess.run(["git", "add", "--", "nested"], cwd=self.root, check=True)
        self.assertNotEqual(self.run_tool("fetch").returncode, 0)
        self.assertFalse(self.calls.exists())
        subprocess.run(["git", "add", "--", "Cargo.lock"], cwd=self.root, check=True)
        self.assertEqual(self.run_tool("fetch").returncode, 0)

    def test_links_and_missing_workspace_inputs_fail_before_any_cargo_call(self):
        nested = self.root / "nested"
        nested.mkdir()
        for directory in (self.root, nested):
            (directory / "Cargo.lock").touch()
            (directory / "Cargo.toml").touch()
        subprocess.run(["git", "add", "--", "."], cwd=self.root, check=True)
        for basename in ("Cargo.lock", "Cargo.toml"):
            path = nested / basename
            for kind in ("missing", "symlink"):
                with self.subTest(basename=basename, kind=kind):
                    path.unlink()
                    if kind == "symlink":
                        path.symlink_to(self.root / basename)
                    for args in (("fetch",), ("audit", self.root, "target/audit")):
                        result = self.run_tool(*args)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(f"expected regular workspace input: nested/{basename}".encode(), result.stderr)
                    self.assertFalse(self.calls.exists())
                    if kind == "symlink":
                        path.unlink()
                    path.touch()

    def test_empty_or_partly_failed_git_listing_never_calls_cargo(self):
        self.assertNotEqual(self.run_tool("fetch").returncode, 0)
        self.stub("git", """#!/bin/sh
if [ "$1" = ls-files ]; then printf 'Cargo.lock\\0'; exit 17; fi
exec "$REAL_GIT" "$@"
""")
        self.assertEqual(self.run_tool("fetch").returncode, 17)
        self.assertFalse(self.calls.exists())
        self.assertEqual(list(self.tmp.glob("gnunet-locks.*")), [])


if __name__ == "__main__":
    unittest.main()
