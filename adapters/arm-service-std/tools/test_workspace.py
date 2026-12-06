"""Exercise the reference workspace without compiling ARM or starting services."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from workspace import require_workspace_lints, select, stage, verify_candidate


PACKAGE = Path(__file__).resolve().parents[1]
REPOSITORY = PACKAGE.parents[1]


def metadata(package):
    return json.loads(subprocess.check_output([
        "cargo", "metadata", "--format-version=1", "--no-deps", "--locked", "--offline",
        "--manifest-path", str(package / "Cargo.toml"),
    ], cwd=REPOSITORY))


class IsolatedPackage(unittest.TestCase):
    def test_cargo_selects_the_copied_member_and_detects_changed_declarations(self):
        actual = metadata(PACKAGE)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "workspace"
            package = stage(REPOSITORY, PACKAGE, root, select(actual, PACKAGE))
            self.assertFalse((root / "Cargo.lock").samefile(REPOSITORY / "Cargo.lock"))
            manifest = package / "Cargo.toml"
            self.assertFalse(manifest.samefile(PACKAGE / "Cargo.toml"))
            require_workspace_lints(manifest)
            verify_candidate(actual, PACKAGE, REPOSITORY, metadata(package), package)
            original = manifest.read_text(encoding="utf-8")
            with self.subTest("isolated package opts out of workspace lints"):
                manifest.write_text(original.replace("[lints]\nworkspace = true",
                                                     '[lints.rust]\nunsafe_code = "warn"'),
                                    encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "must inherit workspace lints"):
                    verify_candidate(actual, PACKAGE, REPOSITORY, metadata(package), package)
            manifest.write_text(original, encoding="utf-8")
            with manifest.open("a", encoding="utf-8") as output:
                output.write("\n[dev-dependencies.gnunet-wire]\nworkspace = true\n")
            with self.assertRaisesRegex(ValueError, "contract differs"):
                verify_candidate(actual, PACKAGE, REPOSITORY, metadata(package), package)


if __name__ == "__main__":
    unittest.main()
