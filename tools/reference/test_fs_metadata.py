import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

import fs_metadata
from daemon_compare.fs_metadata_contract import RUST_TARGETS


class FsMetadataCaptureTests(TestCase):
    def test_build_logs_bind_all_four_normal_executables(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            output = root / "output"
            output.mkdir()
            args = SimpleNamespace(output=output)
            actors, originals = {}, {}
            for role, (name, manifest) in RUST_TARGETS.items():
                executable = root / name
                executable.write_bytes(name.encode())
                executable.chmod(0o700)
                log = root / f"{name}.jsonl"
                log.write_text("\n".join(map(json.dumps, (
                    {"reason": "compiler-artifact", "target": {"kind": ["bin"], "name": name},
                     "manifest_path": str(fs_metadata.TOOLS.parent / manifest), "profile": {"test": False},
                     "executable": str(executable)},
                    {"reason": "build-finished", "success": True},
                ))) + "\n", encoding="utf-8")
                setattr(args, role + "_build_log", log)
                originals[role] = log
                actors[role] = executable

            report = {}
            digests = fs_metadata.bind_cargo(args, report, actors)
            self.assertEqual(report["rust_build"].keys(), RUST_TARGETS.keys())
            for role, artifact in report["rust_build"].items():
                retained = output / artifact["path"]
                self.assertEqual(retained.read_bytes(), originals[role].read_bytes())
                self.assertEqual(digests[retained], artifact["sha256"])

            args.output = root / "mismatch"
            args.output.mkdir()
            with self.assertRaisesRegex(ValueError, "differs from the normal binary"):
                fs_metadata.bind_cargo(args, {}, actors | {"rust_publish": actors["rust_identity"]})
            args.rust_publish_build_log = None
            with self.assertRaisesRegex(ValueError, "all four"):
                fs_metadata.bind_cargo(args, {}, actors)

    def test_only_bound_official_libraries_can_qualify_a_c_reader(self):
        bound = Path("/staged/lib/libgnunetfs.so.0")
        official = {bound: "official-sha"}
        participant = {"sha256": "reader-sha"}
        binary = {"mapped_path": "/staged/reader", "artifact": participant}
        library = {"mapped_path": str(bound), "artifact": {"sha256": official[bound]}}
        ambient = {**library, "mapped_path": "/usr/lib/libgnunetfs.so.0"}
        image = {"binary": participant, "mapped_files": [binary, library]}

        self.assertTrue(fs_metadata.image_matches(image, participant, libraries=official, required=official))
        self.assertFalse(fs_metadata.image_matches(image, participant))
        self.assertFalse(fs_metadata.image_matches(image | {"mapped_files": [binary, ambient]}, participant,
                                                  libraries=official, required=official))
