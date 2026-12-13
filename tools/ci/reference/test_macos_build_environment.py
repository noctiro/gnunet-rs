"""Check the shared macOS dependency setup without invoking Homebrew."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase


SCRIPT = Path(__file__).with_name("macos-build-environment.sh")
BREW = """#!/bin/sh
set -eu
test "$HOMEBREW_NO_AUTO_UPDATE" = 1
test "$HOMEBREW_NO_INSTALL_UPGRADE" = 1
case "$1" in
    --prefix)
        test "$2" = --installed
        test -f "$ROOT/$3/installed"
        printf '%s/%s\\n' "$ROOT" "$3"
        ;;
    install)
        shift
        printf '%s\\n' "$@" >> "$ROOT/installed"
        if test -f "$ROOT/refuse"; then exit 42; fi
        for name do : > "$ROOT/$name/installed"; done
        ;;
    *) exit 2 ;;
esac
"""


class MacBuildEnvironment(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bash = shutil.which("bash")
        if cls.bash is None:
            raise RuntimeError("Testing macos-build-environment.sh requires Bash on PATH")

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.executable(self.root / "brew", BREW)
        for name in ("pkgconf", "gettext", "libtool", "libunistring", "sqlite", "curl", "libgcrypt",
                     "libgpg-error", "gmp", "gnutls", "libidn2", "gnupg"):
            prefix = self.root / name
            for child in ("bin", "include", "lib"):
                (prefix / child).mkdir(parents=True)
            if name != "gnupg":
                (prefix / "installed").touch()
        for package, tool in (("pkgconf", "pkg-config"), ("gettext", "gettext"), ("gnupg", "gpg"), ("gnupg", "gpgv")):
            self.executable(self.root / package / "bin" / tool, '#!/bin/sh\ntest "$1" = --version\n')

    @staticmethod
    def executable(path, source):
        path.write_text(source)
        path.chmod(0o700)

    def prepare(self, release=False):
        env = {"ROOT": self.root, "PATH": self.root, "GITHUB_ENV": self.root / "env", "GITHUB_PATH": self.root / "path"}
        return subprocess.run([self.bash, SCRIPT, str(release).lower()], env=env,
                              capture_output=True, text=True, timeout=10)

    def test_installed_libraries_are_reused_without_upgrades(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "installed").exists())
        env = (self.root / "env").read_text()
        self.assertIn("TMPDIR=/private/tmp", env)
        self.assertIn(f"{self.root}/curl/lib/pkgconfig", env)
        self.assertIn(f"-I{self.root}/libgcrypt/include", env)
        self.assertIn(f"-L{self.root}/sqlite/lib", env)

    def test_release_installs_only_missing_packages_and_exposes_verifiers(self):
        (self.root / "curl/installed").unlink()
        result = self.prepare(release=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "installed").read_text().splitlines(), ["curl", "gnupg"])
        self.assertIn(f"{self.root}/gnupg/bin", (self.root / "path").read_text().splitlines())

    def test_failed_install_does_not_publish_an_environment(self):
        (self.root / "sqlite/installed").unlink()
        (self.root / "refuse").touch()
        self.assertEqual(self.prepare().returncode, 42)
        self.assertFalse((self.root / "env").exists())

    def test_incomplete_development_prefix_is_rejected(self):
        (self.root / "curl/include").rmdir()
        result = self.prepare()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing development files for curl", result.stderr)
        self.assertFalse((self.root / "env").exists())
