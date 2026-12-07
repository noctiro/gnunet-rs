"""Check the project and archive passed to the OpenHarmony application tools."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from hap import ABILITY, BUNDLE, MODULE
from provenance import BYTECODE, CONSUMER_RECEIPT, abi_profile, sdk_profile
import verify_consumer
from verify_consumer import SOURCE_FILES, stage_project, stage_source_har, verify_source_har


def write_source_har(package):
    libraries = set(abi_profile())
    for name in (*SOURCE_FILES, *sorted(libraries)):
        path = package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
    return libraries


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

    def test_source_har_stages_assets_and_records_distributed_libraries(self):
        with TemporaryDirectory() as directory:
            package = Path(directory) / "har"
            expected = write_source_har(package)
            extra = package / "src/main/ets/Package.ets"
            extra.write_bytes(b"ArkTS source")
            destination = Path(directory) / "gnunet_node"
            libraries = stage_source_har(package, destination)
            self.assertEqual(libraries, {name: hashlib.sha256(name.encode()).hexdigest() for name in expected})
            self.assertEqual((destination / extra.relative_to(package)).read_bytes(), b"ArkTS source")

    def test_source_har_rejects_invalid_assets_before_staging(self):
        with TemporaryDirectory() as directory:
            package = Path(directory) / "har"
            destination = Path(directory) / "gnunet_node"
            write_source_har(package)
            extra = package / "src/main/ets/Package.ets"
            extra.symlink_to(package / "LICENSE")
            with self.assertRaisesRegex(ValueError, "regular file or directory"):
                stage_source_har(package, destination)
            self.assertFalse(destination.exists())
            extra.unlink()
            (package / "libs/unexpected.so").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "unexpected.so"):
                verify_source_har(package)
            (package / "LICENSE").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "LICENSE"):
                verify_source_har(package)

    def test_consumer_checks_the_built_hap_before_recording_qualification(self):
        revision = "1" * 40
        for case, error in (
            ("success", None),
            ("ordinary run", None),
            ("checkout changed", "Source checkout changed"),
            ("library changed", "changed the distributed native library"),
            ("manifest omitted", "Expected one nonempty module.json"),
            ("wrong ability", "does not contain the consumer entry ability"),
            ("worker omitted", "missing Ark bytecode records"),
        ):
            with self.subTest(case=case), TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                package = root / "package"
                libraries = write_source_har(package)
                qualify = case not in ("ordinary run", "manifest omitted")
                argv = ["verify_consumer.py", str(package), "--sdk-home", str(root / "sdk")]
                if qualify:
                    argv.append("--qualify")

                def build_tool(command, *, cwd=None, **_):
                    if command[0].name == "hvigorw":
                        output = cwd / "entry/build/default/outputs/default/consumer-unsigned.hap"
                        output.parent.mkdir(parents=True)
                        with ZipFile(output, "w") as hap:
                            if case != "manifest omitted":
                                ability = "OtherAbility" if case == "wrong ability" else ABILITY
                                hap.writestr("module.json", json.dumps({
                                    "app": {"bundleName": BUNDLE},
                                    "module": {"name": MODULE, "mainElement": ability},
                                }))
                            for name in sorted(libraries):
                                native = cwd / "gnunet_node" / name
                                data = b"different shared library" if case == "library changed" else native.read_bytes()
                                hap.writestr(name, data)
                            hap.writestr(BYTECODE, b"consumer bytecode")
                    elif command[0].name == "ark_disasm":
                        records = [
                            ".record bundle&entry/ets/entryability/EntryAbility&1.0.0 {}\n",
                            ".record bundle&gnunet_node/ets/GnNode&1.0.0 {}\n",
                        ]
                        if case != "worker omitted":
                            records.append(".record bundle&gnunet_node/ets/workers/GnNodeWorker&1.0.0 {}\n")
                        command[2].write_text("".join(records), encoding="utf-8")

                end = "2" * 40 if case == "checkout changed" else revision
                with (patch.object(sys, "argv", argv), patch.object(verify_consumer, "ROOT", root),
                      patch.object(verify_consumer.shutil, "which", side_effect=str),
                      patch.object(verify_consumer.subprocess, "run", side_effect=build_tool),
                      patch.object(verify_consumer, "checkout_revision", side_effect=[revision, end]),
                      redirect_stderr(StringIO()), redirect_stdout(StringIO()) as stdout):
                    if error is None:
                        verify_consumer.main()
                    else:
                        with self.assertRaisesRegex(SystemExit, error):
                            verify_consumer.main()
                        self.assertEqual(list(root.rglob(CONSUMER_RECEIPT)), [])
                        continue
                hap = Path(stdout.getvalue().strip())
                self.assertTrue(hap.is_file())
                if not qualify:
                    self.assertFalse(hap.with_name(CONSUMER_RECEIPT).exists())
                    continue
                receipt = json.loads(hap.with_name(CONSUMER_RECEIPT).read_text())
                self.assertEqual(receipt["source_revision"], revision)
                self.assertEqual(receipt["native_libraries"].keys(), libraries)


if __name__ == "__main__":
    unittest.main()
