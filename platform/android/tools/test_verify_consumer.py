"""Check the Android SDK consumer's package and managed-device intake."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile

from verify_consumer import (
    JNI_LIBRARY, MavenPublication, copy_with_identity, native_entries, stage_publication,
    stream_sha256, verify_consumer_runtime, verify_native_apk, verify_runtime_results,
)


LIFECYCLE = '<testcase classname="org.gnunet.consumer.NodeLifecycleTest" name="restartKeepsTheOriginalPeer">{}</testcase>'


class NativePublication(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.aar = self.root / "release.aar"
        self.apk = self.root / "consumer.apk"
        self.abi = "x86_64"
        self.library = b"test SDK native library"
        self.coordinate = "org.fixture:node:1"
        self.entry = "maven/org/fixture/node/1/node-1.aar"
        with ZipFile(self.aar, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr(f"jni/{self.abi}/{JNI_LIBRARY}", self.library)

    def stage(self, *, release_sha256=None):
        with ZipFile(self.aar) as archive:
            libraries = native_entries(archive, "jni", [self.abi])
            with archive.open(libraries[self.abi]) as source, (self.root / JNI_LIBRARY).open("xb") as target:
                verified = {self.abi: copy_with_identity(source, target)}
        artifact = self.root / "SDK.zip"
        with ZipFile(artifact, "w") as archive:
            archive.write(self.aar, self.entry)
        consumer = self.root / "consumer"
        with artifact.open("rb") as stream:
            maven = {"artifact": artifact.name, "sha256": stream_sha256(stream), "coordinate": self.coordinate}
            stage_publication(MavenPublication(
                stream, maven, release_sha256 or hashlib.sha256(self.aar.read_bytes()).hexdigest(), verified,
            ), consumer)
        self.assertEqual((consumer / "publication" / self.entry).read_bytes(), self.aar.read_bytes())
        return verified

    def test_qualification_requires_native_bytes_from_the_published_aar(self):
        libraries = self.stage()
        self.assertEqual(libraries, {
            self.abi: {"bytes": len(self.library), "sha256": hashlib.sha256(self.library).hexdigest()},
        })
        for contents in (self.library, b"x" * len(self.library)):
            with ZipFile(self.apk, "w") as archive:
                archive.writestr(f"lib/{self.abi}/{JNI_LIBRARY}", contents)
            if contents == self.library:
                verify_native_apk(self.apk, libraries)
            else:
                with self.assertRaisesRegex(SystemExit, "differ from the published AAR: x86_64"):
                    verify_native_apk(self.apk, libraries)

    def test_maven_zip_requires_the_exact_verified_release_aar(self):
        with self.assertRaisesRegex(SystemExit, "does not contain the verified release AAR"):
            self.stage(release_sha256="0" * 64)

    def test_matching_bytes_cannot_mask_a_compressed_library(self):
        libraries = self.stage()
        with ZipFile(self.apk, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr(f"lib/{self.abi}/{JNI_LIBRARY}", self.library)
        with self.assertRaisesRegex(SystemExit, "native libraries must be uncompressed"):
            verify_native_apk(self.apk, libraries)

    def test_duplicate_abi_cannot_qualify(self):
        with ZipFile(self.aar, "a") as archive, self.assertWarns(UserWarning):
            archive.writestr(f"jni/{self.abi}/{JNI_LIBRARY}", self.library)
        with self.assertRaisesRegex(SystemExit, "Unexpected jni/ native libraries"):
            self.stage()


class RuntimeResults(unittest.TestCase):
    def verify(self, *reports):
        with TemporaryDirectory() as temporary:
            project = Path(temporary)
            directory = project / "build/outputs/androidTest-results/managedDevice/debug/nodeSmoke"
            directory.mkdir(parents=True)
            for index, cases in enumerate(reports):
                (directory / f"TEST-{index}.xml").write_text(f"<testsuite>{cases}</testsuite>", encoding="utf-8")
            verify_runtime_results(project)

    def test_requires_the_original_lifecycle_case(self):
        self.verify(LIFECYCLE.format(""))
        with self.assertRaises(SystemExit):
            self.verify()
        with self.assertRaises(SystemExit):
            self.verify('<testcase classname="org.gnunet.consumer.NodeLifecycleTest" name="unrelated"/>')

    def test_failed_or_skipped_results_are_not_evidence(self):
        for status in ("failure", "error", "skipped"):
            with self.subTest(status=status), self.assertRaises(SystemExit):
                self.verify(LIFECYCLE.format(f"<{status}/>"))

    def test_a_passing_result_cannot_mask_other_results(self):
        passed = LIFECYCLE.format("")
        with self.assertRaises(SystemExit):
            self.verify(passed, LIFECYCLE.format("<failure/>"))
        with self.assertRaises(SystemExit):
            self.verify(passed + passed)


class ConsumerEvidence(unittest.TestCase):
    def setUp(self):
        self.project = Path(self.enterContext(TemporaryDirectory()))
        self.app = self.stage("build/outputs/apk/debug/example.apk", b"app APK bytes")
        self.instrumenter = self.stage("build/outputs/apk/androidTest/debug/example-test.apk", b"APK with tests")
        self.junit = self.stage("build/outputs/androidTest-results/managedDevice/nodeSmoke/TEST-case.xml",
                                f"<testsuite>{LIFECYCLE.format('')}</testsuite>".encode())
        self.observed = {"app_sha256": hashlib.sha256(self.app.read_bytes()).hexdigest(),
                         "test_sha256": hashlib.sha256(self.instrumenter.read_bytes()).hexdigest(),
                         "api": 30, "abi": "x86_64", "process_64_bit": True, "fingerprint": "fixture"}
        self.sdk = {
            "maven": {"artifact": "SDK.zip", "sha256": "1" * 64, "coordinate": "org.fixture:node:1"},
            "aar_sha256": "2" * 64, "native_libraries": {"x86_64": {"bytes": 100, "sha256": "3" * 64}},
        }

    def stage(self, name, contents):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return path

    def observe(self):
        return self.stage("build/outputs/managed_device_android_test_additional_output/"
                          "nodeSmoke/gnunet-installed-apks.json", json.dumps(self.observed).encode())

    def verify(self, *, expected_abi=None, retain_replay=True):
        return verify_consumer_runtime(
            self.project, self.sdk, {"consumerApi": "30"}, self.app,
            expected_abi=expected_abi, retain_replay=retain_replay,
        )

    def test_runtime_verifies_originals_without_exporting_by_default(self):
        self.observe()
        self.assertIsNone(self.verify(retain_replay=False))
        self.assertFalse((self.project / "evidence").exists())
        self.observed["app_sha256"] = "0" * 64
        self.observe()
        with self.assertRaisesRegex(SystemExit, "did not run the verified"):
            self.verify(retain_replay=False)

    def test_runtime_retains_installed_apks_and_their_lifecycle_evidence(self):
        observation = self.observe()
        revision = "a" * 40
        with patch("verify_consumer.clean_checkout_revision", return_value=revision):
            path = self.verify()
        receipt = json.loads(path.read_bytes())
        self.assertEqual(receipt["source_revision"], revision)
        runtime = receipt["runtime"]
        self.assertEqual(runtime["status"], "passed")
        self.assertEqual(runtime["device"], {"api": 30, "abi": "x86_64", "process_64_bit": True,
                                             "fingerprint": "fixture"})
        self.assertEqual(path.with_name("app.apk").read_bytes(), self.app.read_bytes())
        for name, source in (("test.apk", self.instrumenter), ("lifecycle.xml", self.junit),
                             ("gnunet-installed-apks.json", observation)):
            self.assertEqual(path.with_name(name).read_bytes(), source.read_bytes())
            self.assertEqual(runtime[name]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())

    def test_runtime_requires_a_clean_checkout_only_when_retaining_replay(self):
        self.observe()
        with patch("verify_consumer.clean_checkout_revision", return_value=None) as checkout:
            self.assertIsNone(self.verify(retain_replay=False))
            checkout.assert_not_called()
            with self.assertRaisesRegex(ValueError, "requires a clean source checkout"):
                self.verify()
        self.assertFalse((self.project / "evidence").exists())

    def test_different_test_apk_cannot_qualify(self):
        self.observed["test_sha256"] = "0" * 64
        self.observe()
        with self.assertRaisesRegex(SystemExit, "did not run the verified"):
            self.verify()
        self.assertFalse((self.project / "evidence/consumer.json").exists())

    def test_different_device_profile_cannot_qualify(self):
        self.observed["api"] = 29
        self.observe()
        with self.assertRaisesRegex(ValueError, "expected Android API and ABI profile"):
            self.verify()
        self.assertFalse((self.project / "evidence/consumer.json").exists())

    def test_arm64_runs_locally_but_does_not_qualify_for_x64_ci(self):
        self.sdk["native_libraries"]["arm64-v8a"] = {"bytes": 100, "sha256": "4" * 64}
        self.observed["abi"] = "arm64-v8a"
        self.observe()
        self.assertIsNone(self.verify(retain_replay=False))
        with self.assertRaisesRegex(ValueError, "Expected x86_64 for the Android CI managed device, got arm64-v8a"):
            self.verify(expected_abi="x86_64", retain_replay=False)

    def test_non_object_installation_observation_cannot_qualify(self):
        self.observe().write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid managed-device installation observation"):
            self.verify()
