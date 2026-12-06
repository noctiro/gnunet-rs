"""Check the independent Android consumer built from the published Maven ZIP."""

import hashlib
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tools/ci/sdk-consumers/android"
JNI_LIBRARY = "libgnunet_node_android.so"
TEST_CLASS = "org.gnunet.consumer.NodeLifecycleTest"
TEST_NAME = "restartKeepsTheOriginalPeer"
INSTALLED_APKS = "gnunet-installed-apks.json"
CONSUMER_RECEIPT = "consumer.json"
FLAT_AAR = "gnunet-node-android.aar"
MAVEN_ZIP = "gnunet-node-android-maven.zip"
MAVEN_MODULE = "io.github.noctiro:gnunet-node-android"
RUNTIME_CASE = f"{TEST_CLASS}.{TEST_NAME}"
RUNTIME_FILES = ("test.apk", INSTALLED_APKS, "lifecycle.xml")


def stream_sha256(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def file_identity(path):
    with path.open("rb") as stream:
        size = stream.seek(0, 2)
        stream.seek(0)
        return {"bytes": size, "sha256": stream_sha256(stream)}


def native_libraries(path, directory, targets, *, uncompressed=False):
    expected = {f"{directory}/{abi}/{JNI_LIBRARY}": abi for abi in targets}
    with zipfile.ZipFile(path) as archive:
        libraries = [entry for entry in archive.infolist()
                     if entry.filename.startswith(f"{directory}/") and entry.filename.endswith(".so")]
        names = sorted(entry.filename for entry in libraries)
        if names != sorted(expected):
            raise SystemExit(f"Unexpected {path.suffix.upper()[1:]} native libraries: {names}")
        # zipalign skips compressed entries; require direct mapping from the APK.
        if uncompressed:
            compressed = sorted(entry.filename for entry in libraries if entry.compress_type != zipfile.ZIP_STORED)
            if compressed:
                raise SystemExit(f"Consumer APK native libraries must be uncompressed: {compressed}")
        observed = {}
        for entry in libraries:
            with archive.open(entry) as stream:
                observed[expected[entry.filename]] = {
                    "bytes": entry.file_size, "sha256": stream_sha256(stream),
                }
        return observed


def verify_native_apk(apk, expected):
    observed = native_libraries(apk, "lib", expected, uncompressed=True)
    changed = sorted(abi for abi in expected if observed[abi] != expected[abi])
    if changed:
        raise SystemExit(f"Consumer APK native libraries differ from the published AAR: {', '.join(changed)}")


def verify_apk(apk, expected, build_tools):
    verify_native_apk(apk, expected)
    try:
        subprocess.run([build_tools / "zipalign", "-c", "-P", "16", "-v", "4", apk], check=True)
    except subprocess.CalledProcessError as error:
        raise SystemExit("Consumer APK failed the 16 KiB native ZIP alignment check") from error
    missing = {"Lorg/gnunet/consumer/NodeLifecycle;", "Lorg/gnunet/sdk/GnunetNode;", "Lkotlin/jvm/internal/Intrinsics;"}
    with subprocess.Popen([build_tools / "dexdump", "-n", apk], stdout=subprocess.PIPE,
                          text=True, errors="replace") as process:
        for line in process.stdout:
            field, _, value = line.partition(":")
            if field.strip() == "Class descriptor":
                missing.discard(value.strip().strip("'"))
        if process.wait():
            raise SystemExit("Could not inspect the consumer APK bytecode")
    if missing:
        raise SystemExit(f"Consumer APK is missing class definitions: {sorted(missing)}")


def verify_lifecycle_reports(reports):
    case = None
    case_report = None
    for report in reports:
        for result in ET.parse(report).iter("testcase"):
            if case is not None:
                raise SystemExit("Expected exactly one Android consumer lifecycle testcase")
            case = result
            case_report = report
    if case is None or (case.get("classname"), case.get("name")) != (TEST_CLASS, TEST_NAME):
        raise SystemExit("The consumer did not report the expected node lifecycle testcase")
    if any(case.find(status) is not None for status in ("failure", "error", "skipped")):
        raise SystemExit("The Android consumer lifecycle testcase did not pass")
    return case_report


def verify_runtime_results(project):
    reports = project / "build/outputs/androidTest-results/managedDevice"
    return verify_lifecycle_reports(reports.rglob("TEST-*.xml"))


def installed_device(path, profile, libraries, app, instrumenter):
    try:
        observed = json.loads(path.read_bytes())
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SystemExit("Invalid managed-device installation observation") from error
    if not isinstance(observed, dict):
        raise SystemExit("Invalid managed-device installation observation")
    if (observed.get("app_sha256") != app["sha256"]
            or observed.get("test_sha256") != instrumenter["sha256"]):
        raise SystemExit("Managed device did not run the retained consumer and test APKs")
    abi, fingerprint = observed.get("abi"), observed.get("fingerprint")
    if (type(observed.get("api")) is not int or observed["api"] != int(profile["consumerApi"])
            or not isinstance(abi, str) or abi not in libraries
            or observed.get("process_64_bit") is not True
            or not isinstance(fingerprint, str) or not fingerprint.strip()):
        raise SystemExit("Managed device did not run the expected Android API and ABI profile")
    return {name: observed[name] for name in ("api", "abi", "process_64_bit", "fingerprint")}


def runtime_evidence(evidence, profile, libraries, app):
    files = {name: file_identity(evidence / name) for name in RUNTIME_FILES}
    verify_lifecycle_reports([evidence / "lifecycle.xml"])
    device = installed_device(evidence / INSTALLED_APKS, profile, libraries, app, files["test.apk"])
    return {"case": RUNTIME_CASE, "status": "passed", "device": device, **files}


def one_file(directory, pattern, description):
    files = list(directory.rglob(pattern))
    if len(files) != 1 or not files[0].is_file():
        raise SystemExit(f"Expected exactly one {description} under {directory}")
    return files[0]


def write_consumer_evidence(project, sdk, profile, apk, mode):
    evidence = project / "evidence"
    evidence.mkdir()

    shutil.copyfile(apk, evidence / "app.apk")
    app = file_identity(evidence / "app.apk")
    receipt = {"schema": 2, "kind": "android-sdk-consumer", "mode": mode, **sdk, "app.apk": app}
    if mode == "runtime":
        report = verify_runtime_results(project)
        observations = project / "build/outputs/managed_device_android_test_additional_output"
        installed = one_file(observations, INSTALLED_APKS, "managed-device installation observation")
        test_apk = one_file(project / "build/outputs/apk/androidTest/debug", "*.apk", "test APK")
        for source, name in zip((test_apk, installed, report), RUNTIME_FILES, strict=True):
            shutil.copyfile(source, evidence / name)
        receipt["runtime"] = runtime_evidence(evidence, profile, sdk["native_libraries"], app)
    path = evidence / CONSUMER_RECEIPT
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def clean_checkout_revision(root=ROOT):
    def git(*arguments):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-C", root, *arguments],
            stderr=subprocess.DEVNULL, text=True,
        ).strip()

    try:
        if Path(git("rev-parse", "--show-toplevel")).resolve() != root.resolve():
            return None
        revision = git("rev-parse", "--verify", "HEAD^{commit}")
        if not git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
            return revision
    except (OSError, subprocess.CalledProcessError):
        pass
    return None


def maven_aar_path(coordinate):
    group, name, version = coordinate.split(":")
    segments = (*group.split("."), name, version)
    if any(not re.fullmatch(r"[0-9A-Za-z_+-][0-9A-Za-z_.+-]*", segment) for segment in segments):
        raise ValueError("Invalid Android Maven coordinate")
    return Path("maven", *segments, f"{name}-{version}.aar")


def verify_maven_aar(archive, coordinate, expected_sha256, *, size=None):
    name = maven_aar_path(coordinate).as_posix()
    matches = [entry for entry in archive.infolist() if entry.filename == name]
    if len(matches) != 1 or (size is not None and matches[0].file_size != size):
        raise SystemExit("Android Maven ZIP does not contain exactly one verified release AAR")
    with archive.open(matches[0]) as stream:
        digest = stream_sha256(stream)
    if digest != expected_sha256:
        raise SystemExit("Android Maven ZIP does not contain the verified release AAR")
    return digest


def stage_publication(receipt_path, targets, project):
    receipt = json.loads(receipt_path.read_bytes())
    publication = receipt["maven"]
    with receipt_path.with_name(publication["artifact"]).open("rb") as artifact:
        if stream_sha256(artifact) != publication["sha256"]:
            raise SystemExit("Android Maven ZIP checksum mismatch")
        artifact.seek(0)
        with zipfile.ZipFile(artifact) as archive:
            aar_digest = verify_maven_aar(archive, publication["coordinate"], receipt["sha256"])
            shutil.copytree(FIXTURE, project)
            archive.extractall(project / "publication")

    aar = project / "publication" / maven_aar_path(publication["coordinate"])
    return {"source_revision": clean_checkout_revision(), "maven": publication, "aar_sha256": aar_digest,
            "native_libraries": native_libraries(aar, "jni", targets)}


def build_consumer(receipt_path, profile, targets, project, gradle, build_tools, jobs, mode):
    project = Path(project)
    sdk = stage_publication(receipt_path, targets, project)
    command = [
        gradle, "--no-daemon", "--console", "plain", "--max-workers", jobs, "-p", str(project),
        f"-PgnunetNodeCoordinate={sdk['maven']['coordinate']}",
        f"-PsdkCompile={profile['compileSdk']}", f"-PsdkMin={profile['minSdk']}",
        f"-PsdkBuildTools={profile['buildTools']}", f"-PsdkNdk={profile['ndk']}",
        f"-PsdkConsumerApi={profile['consumerApi']}",
        "assembleDebug",
    ]
    if mode == "runtime":
        command.extend([
            "--no-build-cache", "-Pandroid.testoptions.manageddevices.emulator.gpu=swiftshader_indirect",
            "nodeSmokeDebugAndroidTest",
        ])
    subprocess.run(command, check=True)
    apk = one_file(project / "build/outputs/apk/debug", "*.apk", "consumer debug APK")
    verify_apk(apk, sdk["native_libraries"], Path(build_tools))
    return write_consumer_evidence(project, sdk, profile, apk, mode)
