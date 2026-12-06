"""Exercise the shared ARM evidence boundary without a C or Cargo build."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import arm_reference as arm


class ArmReferenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source, self.build, self.prefix = (self.root / name for name in ("source", "build", "prefix"))
        for folder in (self.source, self.build, self.prefix / "lib"):
            folder.mkdir(parents=True)
        libraries = [self.record(self.prefix / "lib" / name, name.encode())
                     for name in ("libgnunetarm.so.1", "libgnunetutil.so.1")]
        self.database = self.build / "compile_commands.json"
        self.state = {"tag": arm.PINNED_TAG, "revision": arm.PINNED_REVISION, "tracked_files": 1,
                      "tracked_sources_clean": True}
        self.receipt = {
            "kind": arm.ARM_BUILD, "status": "passed", "source_unchanged": True, "upstream": self.state,
            "build": str(self.build), "prefix": str(self.prefix), "libraries": libraries,
            "commands": [{"name": "meson-setup", "argv": ["meson", "setup", str(self.build), str(self.source)]}],
            "generated_config": self.record(self.build / arm.build_reference.CONFIG_HEADER, b"private config"),
            "compile_commands": self.record(self.database, b"[]"),
            "runtime_environment": arm.build_reference.loader_environment(self.prefix),
        }

    def record(self, path, data):
        path.write_bytes(data)
        return {"path": str(path), "sha256": arm.sha(path)}

    def test_retained_receipt_and_original_builder_have_different_requirements(self):
        path = self.root / "build-result.json"
        path.write_text(json.dumps(self.receipt), encoding="utf-8")
        with patch.object(arm.build_reference, "source_state", return_value=self.state) as current:
            _, inputs = arm.load(path, self.source, arm.ROOT)
            with self.assertRaisesRegex(ValueError, "builder/source-state helper differs"):
                arm.load_with_builder_identity(path, self.source, arm.ROOT)
            builder = arm.ROOT / "tools/reference/build_arm.py"
            self.receipt.update(shared_builder_sha256=arm.sha(arm.build_reference.__file__),
                                builder_sha256=arm.sha(builder))
            path.write_text(json.dumps(self.receipt), encoding="utf-8")
            _, strict_inputs = arm.load_with_builder_identity(path, self.source, arm.ROOT)
        current.assert_called_with(self.source)
        self.assertNotIn(str(builder), inputs)
        self.assertEqual(strict_inputs[str(builder)], self.receipt["builder_sha256"])
        for tool in (arm.MODULE, arm.policy.POLICY, Path(arm.policy.__file__)):
            self.assertEqual(inputs[str(tool)], arm.sha(tool))

    def test_strict_compile_failure_keeps_original_diagnostics(self):
        probe, output = self.root / "probe.c", self.root / "probe"
        probe.write_text("/* compile-only fixture */", encoding="utf-8")
        self.database.write_text(json.dumps([{
            "file": "/source/arm_api.c", "directory": str(self.build),
            "arguments": ["cc", "-Iinclude", "-MQ", "arm.o", "-MF", "arm.d", "-c", "/source/arm_api.c", "-o", "arm.o"],
        }]), encoding="utf-8")
        for compiler, flags in ((b"clang version", ("return-stack-address", "incompatible-pointer-types-discards-qualifiers")),
                                (b"gcc version", ("return-local-addr", "discarded-qualifiers"))):
            with self.subTest(compiler=compiler), patch.object(arm.subprocess, "run", side_effect=(
                    subprocess.CompletedProcess([], 0, compiler, b"version warning"),
                    subprocess.CompletedProcess([], 1, b"compiler stdout", b"qualifier diagnostic\xff"),
            )) as compile_call:
                with self.assertRaisesRegex(RuntimeError, "qualifier diagnostic"):
                    arm.compile_diagnostic_probe(probe, output, self.receipt, strict_fixture=True)
                args = compile_call.call_args.args[0]
                self.assertIn("-Iinclude", args)
                self.assertNotIn("/source/arm_api.c", args)
                self.assertNotIn("arm.o", args)
                self.assertTrue(all(f"-Werror={name}" in args for name in flags))
                self.assertEqual(Path(f"{output}.compile.stderr").read_bytes(), b"qualifier diagnostic\xff")
                log = json.loads(Path(f"{output}.compile.json").read_bytes())
                self.assertEqual(log["exit_code"], 1)
                self.assertEqual(bytes.fromhex(log["compiler_version_stdout_hex"]), compiler)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
