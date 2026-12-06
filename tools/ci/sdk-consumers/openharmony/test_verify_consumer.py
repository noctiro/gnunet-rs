"""Check the project and archive passed to the OpenHarmony application tools."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from provenance import abi_profile, sdk_profile
from verify_consumer import SOURCE_FILES, source_inputs, stage_project, verify_source_har


class ConsumerInputs(unittest.TestCase):
    def test_pinned_api_reaches_the_build_project(self):
        with TemporaryDirectory() as directory:
            project = Path(directory)
            current = sdk_profile()["api"]
            for api in (current, current + 1):
                stage_project(project, api)
                profile = json.loads((project / "build-profile.json5").read_text())
                product, = profile["app"]["products"]
                self.assertEqual([product[key] for key in (
                    "compileSdkVersion", "targetSdkVersion", "compatibleSdkVersion")], [api] * 3)
            self.assertFalse((project / "build-profile.json5.in").exists())

    def test_downloaded_har_requires_assets_and_exact_libraries(self):
        with TemporaryDirectory() as directory:
            package = Path(directory)
            expected = {}
            for name in SOURCE_FILES:
                file = package / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"fixture")
            for path in abi_profile():
                file = package / path
                file.parent.mkdir(parents=True)
                file.write_bytes(path.encode())
                expected[path] = file
            self.assertEqual(verify_source_har(package), expected)
            libraries, original = source_inputs(package)
            self.assertEqual(libraries.keys(), expected.keys())
            extra = package / "src/main/ets/Package.ets"
            extra.write_bytes(b"a")
            _, added = source_inputs(package)
            self.assertNotEqual(original, added, "an unlisted ArkTS file affects the package")
            extra.write_bytes(b"b")
            self.assertNotEqual(added, source_inputs(package)[1], "same-length edits affect the digest")
            extra.unlink()
            self.assertEqual(original, source_inputs(package)[1])
            extra.symlink_to(package / "LICENSE")
            with self.assertRaisesRegex(ValueError, "regular file or directory"):
                source_inputs(package)
            extra.unlink()
            (package / "libs/unexpected.so").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "unexpected.so"):
                verify_source_har(package)
            (package / "LICENSE").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "LICENSE"):
                verify_source_har(package)


if __name__ == "__main__":
    unittest.main()
