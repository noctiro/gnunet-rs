"""Exercise the offline Android replay with small release and managed-device fixtures."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile

from replay_consumer import sdk_version, verify_downloads
from sdk_profile import read_profile
from test_verify_consumer import LIFECYCLE
from verify_consumer import (
    CONSUMER_RECEIPT, FLAT_AAR, INSTALLED_APKS, JNI_LIBRARY, MAVEN_MODULE, MAVEN_ZIP,
    file_identity, maven_aar_path, native_libraries, verify_consumer_runtime,
)


class ReplayConsumer(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.profile, self.targets = read_profile()
        self.revision = "a" * 40
        self.checkout = self.enterContext(patch("replay_consumer.clean_checkout_revision", return_value=self.revision))
        publication = self.root / "publication"
        publication.mkdir()
        self.manifest = publication / "artifact.json"
        self.aar = self.root / FLAT_AAR
        self.maven = publication / MAVEN_ZIP
        self.coordinate = f"{MAVEN_MODULE}:{sdk_version()}"
        self.entry = maven_aar_path(self.coordinate).as_posix()
        self.make_apk(self.aar, "jni")
        with ZipFile(self.maven, "w") as archive:
            archive.write(self.aar, self.entry)

        project = publication / "build.ABC123/consumer"
        self.app = project / "build/outputs/apk/debug/consumer.apk"
        self.instrumenter = project / "build/outputs/apk/androidTest/debug/consumer-test.apk"
        self.make_apk(self.app, "lib")
        self.make_apk(self.instrumenter, "test")
        self.junit = project / "build/outputs/androidTest-results/managedDevice/nodeSmoke/TEST-case.xml"
        self.junit.parent.mkdir(parents=True)
        self.junit.write_text(f"<testsuite>{LIFECYCLE.format('')}</testsuite>", encoding="utf-8")
        observation = project / "build/outputs/managed_device_android_test_additional_output/nodeSmoke" / INSTALLED_APKS
        observation.parent.mkdir(parents=True)
        self.ci_abi = self.profile["consumerCiAbi"]
        self.write_record(observation, {"app_sha256": file_identity(self.app)["sha256"],
                                        "test_sha256": file_identity(self.instrumenter)["sha256"],
                                        "api": int(self.profile["consumerApi"]), "abi": self.ci_abi,
                                        "process_64_bit": True, "fingerprint": "fixture"})
        sdk = {
            "aar_sha256": file_identity(self.aar)["sha256"],
            "maven": {"artifact": MAVEN_ZIP, "coordinate": self.coordinate, "sha256": file_identity(self.maven)["sha256"]},
            "native_libraries": native_libraries(self.aar, "jni", self.targets),
        }
        with patch("verify_consumer.clean_checkout_revision", return_value=self.revision):
            receipt_path = verify_consumer_runtime(project, sdk, self.profile, self.app,
                                                   expected_abi=self.ci_abi, retain_replay=True)
        self.evidence = receipt_path.parent
        self.receipt = self.load_record(receipt_path)
        self.publication = {
            "artifact": FLAT_AAR, "sha256": sdk["aar_sha256"], "maven": sdk["maven"], "abis": list(self.targets),
            "min_sdk": int(self.profile["minSdk"]), "compile_sdk": int(self.profile["compileSdk"]),
            "gradle": self.profile["gradleVersion"], "ndk": self.profile["ndk"],
            "consumer": {"path": "build.ABC123/consumer/evidence", "sha256": file_identity(receipt_path)["sha256"]},
        }
        self.write_record(self.manifest, self.publication)
        self.digest = self.publication["consumer"]["sha256"]

    def make_apk(self, path, directory, payload=b""):
        path.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(path, "w") as archive:
            for abi in self.targets:
                archive.writestr(f"{directory}/{abi}/{JNI_LIBRARY}", abi.encode() + payload)

    def write_record(self, path, record):
        path.write_text(json.dumps(record), encoding="utf-8")

    def load_record(self, path):
        return json.loads(path.read_bytes())

    def reseal_fixture(self):
        # Simulate an original digest for a job which emitted unacceptable evidence.
        path = self.evidence / CONSUMER_RECEIPT
        self.write_record(path, self.receipt)
        self.digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.publication["consumer"]["sha256"] = self.digest
        self.write_record(self.manifest, self.publication)

    def replay(self, *, output_aar=None):
        return verify_downloads(self.manifest, self.evidence, self.revision, self.digest, output_aar=output_aar)

    def test_accepts_the_candidate_and_its_original_runtime_evidence(self):
        self.assertEqual(self.replay(), self.receipt["maven"]["sha256"])

    def test_exports_the_exact_aar_after_replay(self):
        output = self.manifest.with_name(FLAT_AAR)
        self.replay(output_aar=output)
        self.assertEqual(output.read_bytes(), self.aar.read_bytes())
        with self.assertRaises(FileExistsError):
            self.replay(output_aar=output)

    def test_replay_rejects_a_symlinked_evidence_directory(self):
        outside = self.evidence.rename(self.root / "outside")
        self.evidence.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "consumer evidence directory"):
            self.replay()

    def other_abi(self):
        return "arm64-v8a" if self.ci_abi != "arm64-v8a" else "x86_64"

    def test_requires_an_independent_digest_and_a_clean_candidate_checkout(self):
        original = self.digest
        self.digest = "b" * 64
        with self.assertRaisesRegex(ValueError, "original CI summary SHA-256"):
            self.replay()
        self.digest = original
        for checkout in (None, "b" * 40):
            self.checkout.return_value = checkout
            with self.assertRaisesRegex(ValueError, "clean checkout of candidate"):
                self.replay()

    def test_rejects_build_only_reports_and_wrong_candidate_receipts(self):
        self.receipt["source_revision"] = "b" * 40
        self.reseal_fixture()
        with self.assertRaisesRegex(ValueError, "different candidate"):
            self.replay()
        self.receipt["source_revision"] = self.revision
        self.receipt["mode"] = "build"
        self.receipt.pop("runtime")
        self.reseal_fixture()
        with self.assertRaisesRegex(ValueError, "runtime consumer"):
            self.replay()

    def test_rejects_a_maven_zip_with_duplicate_release_aar_entries(self):
        with warnings.catch_warnings(), ZipFile(self.maven, "a") as archive:
            warnings.simplefilter("ignore", UserWarning)
            archive.write(self.aar, self.entry)
        digest = file_identity(self.maven)["sha256"]
        self.publication["maven"]["sha256"] = self.receipt["maven"]["sha256"] = digest
        self.reseal_fixture()
        with self.assertRaisesRegex(SystemExit, "exactly one verified release AAR"):
            self.replay()

    def test_rejects_the_wrong_release_profile_and_maven_aar(self):
        self.publication["abis"].remove("x86_64")
        self.write_record(self.manifest, self.publication)
        with self.assertRaisesRegex(ValueError, "candidate SDK profile"):
            self.replay()
        self.publication["abis"] = list(self.targets)
        self.write_record(self.manifest, self.publication)
        self.make_apk(self.aar, "jni", b"replacement")
        with ZipFile(self.maven, "w") as archive:
            archive.write(self.aar, self.entry)
        with self.assertRaisesRegex(ValueError, "Maven ZIP checksum mismatch"):
            self.replay()
        digest = file_identity(self.maven)["sha256"]
        self.publication["maven"]["sha256"] = self.receipt["maven"]["sha256"] = digest
        self.reseal_fixture()
        with self.assertRaisesRegex(SystemExit, "does not contain the verified release AAR"):
            self.replay()

    def test_rejects_an_oversized_maven_aar(self):
        with patch("verify_consumer.MAX_ARTIFACT_BYTES", self.aar.stat().st_size - 1):
            with self.assertRaisesRegex(SystemExit, "Maven AAR must contain"):
                self.replay()

    def test_rechecks_that_the_app_contains_the_published_jni_bytes(self):
        app = self.evidence / "app.apk"
        self.make_apk(app, "lib", b"replacement")
        self.receipt["app.apk"] = file_identity(app)
        self.reseal_fixture()
        output = self.manifest.with_name(FLAT_AAR)
        with self.assertRaisesRegex(SystemExit, "differ from the published AAR"):
            self.replay(output_aar=output)
        self.assertFalse(output.exists())

    def test_rechecks_the_device_and_instrumentation_bindings(self):
        installed_path = self.evidence / INSTALLED_APKS
        installed = self.load_record(installed_path)
        installed["abi"] = self.other_abi()
        self.write_record(installed_path, installed)
        with self.assertRaisesRegex(ValueError, f"{self.ci_abi} for the Android CI"):
            self.replay()
        installed["abi"] = self.ci_abi
        self.write_record(installed_path, installed)
        self.make_apk(self.evidence / "test.apk", "test", b"replacement")
        with self.assertRaisesRegex(SystemExit, "did not run the verified"):
            self.replay()

    def test_rechecks_the_actual_xml_and_its_identity(self):
        path = self.evidence / "lifecycle.xml"
        path.write_text(f"<testsuite>{LIFECYCLE.format('<failure/>')}</testsuite>", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "lifecycle testcase did not pass"):
            self.replay()
        path.write_text(f"<testsuite>{LIFECYCLE.format('')}</testsuite>\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "runtime evidence does not match"):
            self.replay()


if __name__ == "__main__":
    unittest.main()
