"""Verify the downloaded Android SDK and consumer files for release replay."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory
import tomllib
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile

from sdk_profile import read_profile
from verify_consumer import (
    CONSUMER_RECEIPT, FLAT_AAR, MAVEN_MODULE, MAVEN_ZIP, MAX_ARTIFACT_BYTES, ROOT, RUNTIME_FILES,
    clean_checkout_revision, file_identity, native_libraries, stream_sha256,
    extract_maven_aar, maven_aar_entry, verify_lifecycle_reports, verify_native_apk,
    verify_runtime_installation,
)


DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
METADATA_BYTES = 1 << 20


def retained_file(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"Expected a regular, nonempty Android artifact of at most {limit} bytes: {path}")
    return path


def read_record(raw):
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("Expected an Android evidence record")
    return record


def sdk_version():
    sdk = tomllib.loads((ROOT / "platform/sdk/Cargo.toml").read_text(encoding="utf-8"))["package"]
    version = sdk["version"]
    if version == {"workspace": True}:
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("Expected a Cargo version for the Android SDK")
    return version


def publication_binding(manifest, receipt, receipt_digest):
    consumer = manifest.get("consumer")
    if not isinstance(consumer, dict) or consumer.get("sha256") != receipt_digest:
        raise ValueError("Android publication does not link the original CI consumer receipt")
    maven = manifest.get("maven")
    if not isinstance(maven, dict) or maven != receipt.get("maven"):
        raise ValueError("Android Maven publication does not match the CI consumer receipt")
    if manifest.get("artifact") != FLAT_AAR or manifest.get("sha256") != receipt.get("aar_sha256"):
        raise ValueError("Android release AAR does not match the CI consumer receipt")
    return maven


def release_libraries(publication, receipt, profile, targets, receipt_digest, aar):
    manifest = read_record(retained_file(publication, METADATA_BYTES).read_bytes())
    if (manifest.get("abis") != list(targets)
            or type(manifest.get("min_sdk")) is not int or manifest["min_sdk"] != int(profile["minSdk"])
            or type(manifest.get("compile_sdk")) is not int or manifest["compile_sdk"] != int(profile["compileSdk"])
            or manifest.get("ndk") != profile["ndk"] or manifest.get("gradle") != profile["gradleVersion"]):
        raise ValueError("Android publication does not match the candidate SDK profile")
    maven = publication_binding(manifest, receipt, receipt_digest)
    coordinate = f"{MAVEN_MODULE}:{sdk_version()}"
    if maven.get("artifact") != MAVEN_ZIP or maven.get("coordinate") != coordinate:
        raise ValueError("Android Maven publication does not match the candidate")

    with retained_file(publication.with_name(MAVEN_ZIP), MAX_ARTIFACT_BYTES).open("rb") as stream:
        if stream_sha256(stream) != maven.get("sha256"):
            raise ValueError("Android Maven ZIP checksum mismatch")
        stream.seek(0)
        with ZipFile(stream) as archive:
            extract_maven_aar(archive, maven_aar_entry(archive, coordinate), receipt["aar_sha256"], aar)
    return native_libraries(aar, "jni", targets)


def runtime_receipt(evidence, revision, receipt_digest):
    if not isinstance(receipt_digest, str) or not DIGEST.fullmatch(receipt_digest):
        raise ValueError("Expected the original CI summary SHA-256")
    if not stat.S_ISDIR(evidence.lstat().st_mode):
        raise ValueError(f"Expected an Android consumer evidence directory: {evidence}")
    original = retained_file(evidence / CONSUMER_RECEIPT, METADATA_BYTES).read_bytes()
    if hashlib.sha256(original).hexdigest() != receipt_digest:
        raise ValueError("Android consumer receipt does not match the original CI summary SHA-256")
    receipt = read_record(original)
    runtime = receipt.get("runtime")
    if (type(receipt.get("schema")) is not int or receipt["schema"] != 2
            or receipt.get("kind") != "android-sdk-consumer" or receipt.get("mode") != "runtime"
            or not isinstance(runtime, dict) or runtime.get("status") != "passed"):
        raise ValueError("Expected Android runtime consumer evidence")
    if receipt.get("source_revision") != revision:
        raise ValueError("Android consumer evidence is from a different candidate")
    return receipt


def verify_downloads(publication, evidence, revision, receipt_digest, *, output_aar=None):
    if not REVISION.fullmatch(revision):
        raise ValueError("Expected the full lowercase candidate Git revision")
    if clean_checkout_revision() != revision:
        raise ValueError(f"Android SDK replay requires a clean checkout of candidate {revision}")
    receipt = runtime_receipt(evidence, revision, receipt_digest)

    profile, targets = read_profile()
    with TemporaryDirectory(dir=output_aar.parent if output_aar is not None else None) as work:
        aar = Path(work) / FLAT_AAR
        libraries = release_libraries(publication, receipt, profile, targets, receipt_digest, aar)
        verify_retained_runtime(evidence, receipt, profile, libraries)
        if output_aar is not None:
            os.link(aar, output_aar)
    return receipt["maven"]["sha256"]


def verify_retained_runtime(evidence, receipt, profile, libraries):
    if libraries != receipt.get("native_libraries"):
        raise ValueError("Android release AAR native libraries do not match the CI consumer receipt")
    app = retained_file(evidence / "app.apk", MAX_ARTIFACT_BYTES)
    app_identity = file_identity(app)
    if app_identity != receipt.get("app.apk"):
        raise ValueError("Retained Android application APK does not match the CI consumer receipt")
    verify_native_apk(app, libraries)
    files = {name: retained_file(evidence / name, MAX_ARTIFACT_BYTES if name == "test.apk" else METADATA_BYTES)
             for name in RUNTIME_FILES}
    verify_lifecycle_reports([files["lifecycle.xml"]])
    runtime = verify_runtime_installation(files, profile, libraries, app_identity,
                                          expected_abi=profile["consumerCiAbi"], retain_replay=True)
    if runtime != receipt.get("runtime"):
        raise ValueError("Retained Android runtime evidence does not match the CI consumer receipt")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--publication", required=True, type=Path, help="generated artifact.json")
    parser.add_argument("--evidence", required=True, type=Path, help="extracted consumer artifact directory")
    parser.add_argument("--revision", required=True, help="full candidate Git revision")
    parser.add_argument("--receipt-sha256", required=True, metavar="SHA256",
                        help="independently recorded digest from the original CI job summary")
    parser.add_argument("--output-aar", type=Path, help="write the verified release AAR to a new file")
    args = parser.parse_args()
    try:
        digest = verify_downloads(args.publication, args.evidence, args.revision, args.receipt_sha256,
                                  output_aar=args.output_aar)
    except (BadZipFile, ET.ParseError, KeyError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified Android SDK runtime consumer for {args.revision}")
    print(f"{digest}  {MAVEN_ZIP}")


if __name__ == "__main__":
    main()
