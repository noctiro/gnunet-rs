#!/usr/bin/env python3
"""Exercise checkout identity and ownership against local Git remotes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import checkout


def git(directory, *args):
    return subprocess.check_output(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=directory, text=True,
    ).strip()


class CheckoutTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = patch.dict(os.environ, {
            "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(self.root / "isolated.gitconfig"),
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        git(self.root, "config", "--global", f"url.{self.root.as_uri()}/.insteadOf", checkout.HTTPS)
        self.remote = self.root / checkout.REPOSITORY.rsplit("/", 1)[1]
        self.remote.mkdir()
        git(self.remote, "init", "-q")
        git(self.remote, "commit", "-qm", "original", "--allow-empty")
        self.pin = git(self.remote, "rev-parse", "HEAD")
        self.tag = "v1.0.0"
        git(self.remote, "tag", "-am", "annotated release", self.tag)
        self.destination = self.root / "checkout"

    def test_annotated_tag_and_optional_submodule(self):
        dependency = self.root / "support.git"
        dependency.mkdir()
        git(dependency, "init", "-q")
        (dependency / "data").write_text("support input")
        git(dependency, "add", "data")
        git(dependency, "commit", "-qm", "support")
        git(self.remote, "submodule", "add", "--quiet", "../support.git", "support")
        git(self.remote, "commit", "-qm", "with support")
        git(self.remote, "tag", "-fam", "annotated release", self.tag)
        revision = git(self.remote, "rev-parse", "HEAD")
        with patch.object(checkout, "reference_target", return_value=(self.tag, revision)):
            checkout.checkout(self.destination, submodules=True)
        self.assertEqual(git(self.destination, "cat-file", "-t", self.tag), "tag")
        self.assertEqual(git(self.destination, "rev-parse", "HEAD"), revision)
        self.assertEqual((self.destination / "support/data").read_text(), "support input")

    def test_moved_tag_rejected_without_a_checkout(self):
        git(self.remote, "commit", "-qm", "other commit", "--allow-empty")
        git(self.remote, "tag", "-fam", "moved release", self.tag)
        with patch.object(checkout, "reference_target", return_value=(self.tag, self.pin)):
            with self.assertRaisesRegex(ValueError, f"expected {self.pin}"):
                checkout.checkout(self.destination)
        self.assertFalse(self.destination.exists())

    def test_independent_pin_and_existing_directory(self):
        git(self.remote, "commit", "-qm", "newer commit", "--allow-empty")
        with self.assertRaisesRegex(ValueError, "full 40-digit"):
            checkout.checkout(self.destination, revision=self.pin[:12])
        self.assertFalse(self.destination.exists())
        latest = git(self.remote, "rev-parse", "HEAD")
        with patch.dict(os.environ, {"GIT_DIR": str(self.remote / ".git"), "GIT_WORK_TREE": str(self.remote)}):
            checkout.checkout(self.destination, revision=self.pin)
        self.assertEqual(git(self.remote, "rev-parse", "HEAD"), latest)
        self.assertEqual(git(self.destination, "rev-parse", "HEAD"), self.pin)
        self.assertEqual(git(self.destination, "tag", "--list"), "")
        (self.destination / "keep").write_text("existing data")
        with self.assertRaises(FileExistsError):
            checkout.checkout(self.destination, revision=self.pin)
        self.assertEqual((self.destination / "keep").read_text(), "existing data")


if __name__ == "__main__":
    unittest.main()
