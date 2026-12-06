import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sources import package_roots, package_sources


class LocalSources(unittest.TestCase):
    def test_transitive_platform_inputs_use_cargo_paths_and_exclude_unrelated_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            def package(name, directory, *deps):
                return {"name": name, "manifest_path": str(root / directory / "Cargo.toml"),
                        "dependencies": list(deps)}
            dependency = {"name": "alias", "path": str(root / "shared" / "provider"),
                          "kind": "dev", "target": "cfg(windows)"}
            metadata = {"packages": [
                package("consumer", "tool", {"path": str(root / "host")}),
                package("host", "host", dependency, {"name": "registry-dep"}),
                package("provider", "shared/provider", {"path": str(root / "host")}),
                package("other", "other"),
            ]}
            with patch("sources.subprocess.check_output", return_value=json.dumps(metadata).encode()):
                self.assertEqual(package_roots(root, ["cargo"], "consumer"),
                                 sorted([root / "tool", root / "host", root / "shared/provider"]))
                for row in metadata["packages"]:
                    manifest = Path(row["manifest_path"])
                    manifest.parent.mkdir(parents=True)
                    manifest.touch()
                before = set(package_sources(root, ["cargo"], "consumer"))
                nested = root / "shared/provider/new.rs"
                nested.touch()
                (root / "other/unrelated.rs").touch()
                (root / "tool/target").mkdir()
                (root / "tool/target/output").touch()
                self.assertEqual(set(package_sources(root, ["cargo"], "consumer")), before | {nested})


if __name__ == "__main__":
    unittest.main()
