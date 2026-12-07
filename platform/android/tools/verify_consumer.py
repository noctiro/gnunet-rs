"""Check the independent Android consumer built from the published Maven ZIP."""

from dataclasses import dataclass
import hashlib
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import BinaryIO, TypedDict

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
MAX_ARTIFACT_BYTES = 1 << 30
RUNTIME_CASE = f"{TEST_CLASS}.{TEST_NAME}"
RUNTIME_FILES = ("test.apk", INSTALLED_APKS, "lifecycle.xml")


class FileIdentity(TypedDict):
    bytes: int
    sha256: str


class MavenMetadata(TypedDict):
    artifact: str
    coordinate: str
    sha256: str


@dataclass(frozen=True)
class MavenPublication:
    """The producer's verified package, with its archive open for the consumer."""

    archive: BinaryIO
    metadata: MavenMetadata
    aar_sha256: str
    native_libraries: dict[str, FileIdentity]


def stream_sha256(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def copy_with_identity(source, target) -> FileIdentity:
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(1 << 20):
        digest.update(chunk)
        target.write(chunk)
        size += len(chunk)
    return {"bytes": size, "sha256": digest.hexdigest()}


def file_identity(path):
    with path.open("rb") as stream:
        size = stream.seek(0, 2)
        stream.seek(0)
        return {"bytes": size, "sha256": stream_sha256(stream)}


def native_entries(archive, directory, targets):
    expected = {f"{directory}/{abi}/{JNI_LIBRARY}": abi for abi in targets}
    libraries = [entry for entry in archive.infolist()
                 if entry.filename.startswith(f"{directory}/") and entry.filename.endswith(".so")]
    names = sorted(entry.filename for entry in libraries)
    if names != sorted(expected):
        raise SystemExit(f"Unexpected {directory}/ native libraries: {names}")
    return {expected[entry.filename]: entry for entry in libraries}


def native_libraries(path, directory, targets, *, uncompressed=False):
    with zipfile.ZipFile(path) as archive:
        libraries = native_entries(archive, directory, targets)
        # zipalign skips compressed entries; require direct mapping from the APK.
        if uncompressed:
            compressed = sorted(entry.filename for entry in libraries.values() if entry.compress_type != zipfile.ZIP_STORED)
            if compressed:
                raise SystemExit(f"Consumer APK native libraries must be uncompressed: {compressed}")
        observed = {}
        for abi, entry in libraries.items():
            with archive.open(entry) as stream:
                observed[abi] = {"bytes": entry.file_size, "sha256": stream_sha256(stream)}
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


def verify_device_profile(observed, profile, abis, *, expected_abi):
    if not isinstance(observed, dict):
        raise ValueError("Invalid managed-device installation observation")
    abi, fingerprint = observed.get("abi"), observed.get("fingerprint")
    if (type(observed.get("api")) is not int or observed["api"] != int(profile["consumerApi"])
            or not isinstance(abi, str) or abi not in abis
            or observed.get("process_64_bit") is not True
            or not isinstance(fingerprint, str) or not fingerprint.strip()):
        raise ValueError("Managed device did not run the expected Android API and ABI profile")
    if expected_abi is not None and abi != expected_abi:
        raise ValueError(f"Expected {expected_abi} for the Android CI managed device, got {abi}")
    return {name: observed[name] for name in ("api", "abi", "process_64_bit", "fingerprint")}


def installed_device(path, profile, libraries, app, instrumenter, *, expected_abi):
    try:
        observed = json.loads(path.read_bytes())
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SystemExit("Invalid managed-device installation observation") from error
    device = verify_device_profile(observed, profile, libraries, expected_abi=expected_abi)
    if (observed.get("app_sha256") != app["sha256"]
            or observed.get("test_sha256") != instrumenter["sha256"]):
        raise SystemExit("Managed device did not run the verified consumer and test APKs")
    return device


def verify_runtime_installation(files, profile, libraries, app, *, expected_abi, retain_replay):
    test = file_identity(files["test.apk"])
    device = installed_device(files[INSTALLED_APKS], profile, libraries, app, test, expected_abi=expected_abi)
    if retain_replay:
        return {
            "case": RUNTIME_CASE, "status": "passed", "device": device, "test.apk": test,
            INSTALLED_APKS: file_identity(files[INSTALLED_APKS]),
            "lifecycle.xml": file_identity(files["lifecycle.xml"]),
        }


def one_file(directory, pattern, description):
    files = list(directory.rglob(pattern))
    if len(files) != 1 or not files[0].is_file():
        raise SystemExit(f"Expected exactly one {description} under {directory}")
    return files[0]


def verify_consumer_runtime(project, sdk, profile, apk, *, expected_abi, retain_replay):
    report = verify_runtime_results(project)
    observations = project / "build/outputs/managed_device_android_test_additional_output"
    sources = {
        "test.apk": one_file(project / "build/outputs/apk/androidTest/debug", "*.apk", "test APK"),
        INSTALLED_APKS: one_file(observations, INSTALLED_APKS, "managed-device installation observation"),
        "lifecycle.xml": report,
    }
    app = file_identity(apk)
    runtime = verify_runtime_installation(sources, profile, sdk["native_libraries"], app,
                                          expected_abi=expected_abi, retain_replay=retain_replay)
    if runtime is None:
        return None

    revision = clean_checkout_revision()
    if revision is None:
        raise ValueError("Android SDK release replay requires a clean source checkout")
    evidence = project / "evidence"
    evidence.mkdir()
    for name, source in {"app.apk": apk, **sources}.items():
        shutil.copyfile(source, evidence / name)
    receipt = {
        "schema": 2, "kind": "android-sdk-consumer", "mode": "runtime", **sdk,
        "source_revision": revision, "app.apk": app, "runtime": runtime,
    }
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


def maven_aar_entry(archive, coordinate):
    name = maven_aar_path(coordinate).as_posix()
    matches = [entry for entry in archive.infolist() if entry.filename == name]
    if len(matches) != 1:
        raise SystemExit("Android Maven ZIP does not contain exactly one verified release AAR")
    if not 0 < matches[0].file_size <= MAX_ARTIFACT_BYTES:
        raise SystemExit(f"Android Maven AAR must contain between 1 and {MAX_ARTIFACT_BYTES} bytes")
    return matches[0]


def extract_maven_aar(archive, entry, expected_sha256, output):
    with archive.open(entry) as stream, output.open("xb") as target:
        identity = copy_with_identity(stream, target)
    if identity["sha256"] != expected_sha256:
        raise SystemExit("Android Maven ZIP does not contain the verified release AAR")


def stage_publication(publication: MavenPublication, project):
    with zipfile.ZipFile(publication.archive) as archive:
        entry = maven_aar_entry(archive, publication.metadata["coordinate"])
        shutil.copytree(FIXTURE, project)
        repository = project / "publication"
        archive.extractall(repository, (member for member in archive.infolist() if member != entry))
        aar = repository / entry.filename
        aar.parent.mkdir(parents=True, exist_ok=True)
        extract_maven_aar(archive, entry, publication.aar_sha256, aar)


def build_consumer(publication: MavenPublication, profile, project, gradle, build_tools, jobs, mode, *, retain_replay):
    project = Path(project)
    run_runtime = mode in ("runtime", "ci-runtime")
    stage_publication(publication, project)
    command = [
        gradle, "--no-daemon", "--console", "plain", "--max-workers", jobs, "-p", str(project),
        f"-PgnunetNodeCoordinate={publication.metadata['coordinate']}",
        f"-PsdkCompile={profile['compileSdk']}", f"-PsdkMin={profile['minSdk']}",
        f"-PsdkBuildTools={profile['buildTools']}", f"-PsdkNdk={profile['ndk']}",
        f"-PsdkConsumerApi={profile['consumerApi']}",
        "assembleDebug",
    ]
    if run_runtime:
        command.extend([
            "--no-build-cache", "-Pandroid.testoptions.manageddevices.emulator.gpu=swiftshader_indirect",
            "nodeSmokeDebugAndroidTest",
        ])
    subprocess.run(command, check=True)
    apk = one_file(project / "build/outputs/apk/debug", "*.apk", "consumer debug APK")
    verify_apk(apk, publication.native_libraries, Path(build_tools))
    if run_runtime:
        expected_abi = profile["consumerCiAbi"] if mode == "ci-runtime" else None
        sdk = {"maven": publication.metadata, "aar_sha256": publication.aar_sha256,
               "native_libraries": publication.native_libraries}
        return verify_consumer_runtime(project, sdk, profile, apk,
                                       expected_abi=expected_abi, retain_replay=retain_replay)
