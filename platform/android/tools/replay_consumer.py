"""Replay the downloaded Android SDK runtime evidence against its original CI digest."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import tomllib
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile

from sdk_profile import read_profile
from verify_consumer import (
    CONSUMER_RECEIPT, FLAT_AAR, MAVEN_MODULE, MAVEN_ZIP, ROOT, RUNTIME_FILES,
    clean_checkout_revision, file_identity, native_libraries, runtime_evidence,
    stream_sha256, verify_maven_aar, verify_native_apk,
)


DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
METADATA_BYTES = 1 << 20
BINARY_BYTES = 1 << 30
# The release consumer job runs the API profile on an x86_64 managed device.
CI_ABI = "x86_64"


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


def release_libraries(publication, receipt, profile, targets, receipt_digest):
    manifest = read_record(retained_file(publication, METADATA_BYTES).read_bytes())
    if (manifest.get("abis") != list(targets)
            or type(manifest.get("min_sdk")) is not int or manifest["min_sdk"] != int(profile["minSdk"])
            or type(manifest.get("compile_sdk")) is not int or manifest["compile_sdk"] != int(profile["compileSdk"])
            or manifest.get("ndk") != profile["ndk"] or manifest.get("gradle") != profile["gradleVersion"]):
        raise ValueError("Android publication does not match the candidate SDK profile")
    consumer = manifest.get("consumer")
    if not isinstance(consumer, dict) or consumer.get("sha256") != receipt_digest:
        raise ValueError("Android publication does not link the original CI consumer receipt")
    maven = manifest.get("maven")
    coordinate = f"{MAVEN_MODULE}:{sdk_version()}"
    if (not isinstance(maven, dict) or maven != receipt.get("maven")
            or maven.get("artifact") != MAVEN_ZIP or maven.get("coordinate") != coordinate):
        raise ValueError("Android Maven publication does not match the candidate and CI consumer receipt")
    if manifest.get("artifact") != FLAT_AAR or manifest.get("sha256") != receipt.get("aar_sha256"):
        raise ValueError("Android release AAR does not match the CI consumer receipt")

    aar = retained_file(publication.with_name(FLAT_AAR), BINARY_BYTES)
    identity = file_identity(aar)
    if identity["sha256"] != receipt["aar_sha256"]:
        raise ValueError("Android release AAR checksum mismatch")
    with retained_file(publication.with_name(MAVEN_ZIP), BINARY_BYTES).open("rb") as stream:
        if stream_sha256(stream) != maven.get("sha256"):
            raise ValueError("Android Maven ZIP checksum mismatch")
        stream.seek(0)
        with ZipFile(stream) as archive:
            verify_maven_aar(archive, coordinate, identity["sha256"], size=identity["bytes"])
    return native_libraries(aar, "jni", targets)


def verify_downloads(publication, evidence, revision, receipt_digest):
    if not REVISION.fullmatch(revision):
        raise ValueError("Expected the full lowercase candidate Git revision")
    if not DIGEST.fullmatch(receipt_digest):
        raise ValueError("Expected the original CI summary SHA-256")
    if clean_checkout_revision() != revision:
        raise ValueError(f"Android SDK replay requires a clean checkout of candidate {revision}")
    if not stat.S_ISDIR(evidence.lstat().st_mode):
        raise ValueError(f"Expected an Android consumer evidence directory: {evidence}")
    original = retained_file(evidence / CONSUMER_RECEIPT, METADATA_BYTES).read_bytes()
    if hashlib.sha256(original).hexdigest() != receipt_digest:
        raise ValueError("Android consumer receipt does not match the original CI summary SHA-256")
    receipt = read_record(original)
    if (type(receipt.get("schema")) is not int or receipt["schema"] != 2
            or receipt.get("kind") != "android-sdk-consumer" or receipt.get("mode") != "runtime"):
        raise ValueError("Expected Android runtime consumer evidence")
    if receipt.get("source_revision") != revision:
        raise ValueError("Android consumer evidence is from a different candidate")

    profile, targets = read_profile()
    libraries = release_libraries(publication, receipt, profile, targets, receipt_digest)
    if libraries != receipt.get("native_libraries"):
        raise ValueError("Android release AAR native libraries do not match the CI consumer receipt")
    app = retained_file(evidence / "app.apk", BINARY_BYTES)
    app_identity = file_identity(app)
    if app_identity != receipt.get("app.apk"):
        raise ValueError("Retained Android application APK does not match the CI consumer receipt")
    verify_native_apk(app, libraries)
    for name in RUNTIME_FILES:
        retained_file(evidence / name, BINARY_BYTES if name == "test.apk" else METADATA_BYTES)
    runtime = runtime_evidence(evidence, profile, libraries, app_identity)
    if runtime["device"]["abi"] != CI_ABI:
        raise ValueError(f"Expected {CI_ABI} for the Android CI managed device")
    if runtime != receipt.get("runtime"):
        raise ValueError("Retained Android runtime evidence does not match the CI consumer receipt")
    return receipt["maven"]["sha256"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--publication", required=True, type=Path, help="downloaded artifact.json")
    parser.add_argument("--evidence", required=True, type=Path, help="extracted consumer artifact directory")
    parser.add_argument("--revision", required=True, help="full candidate Git revision")
    parser.add_argument("--receipt-sha256", required=True, metavar="SHA256",
                        help="independently recorded digest from the original CI job summary")
    args = parser.parse_args()
    try:
        digest = verify_downloads(args.publication, args.evidence, args.revision, args.receipt_sha256)
    except (BadZipFile, ET.ParseError, KeyError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified Android SDK runtime consumer for {args.revision}")
    print(f"{digest}  {MAVEN_ZIP}")


if __name__ == "__main__":
    main()
