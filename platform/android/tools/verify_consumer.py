"""Check the independent Android consumer built from the published Maven ZIP."""

import hashlib
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[3] / "tools/ci/android-sdk-consumer"


def verify_apk(apk, targets, dexdump):
    with zipfile.ZipFile(apk) as archive:
        libraries = {name for name in archive.namelist() if name.startswith("lib/") and name.endswith(".so")}
        expected = {f"lib/{abi}/libgnunet_node_android.so" for abi in targets}
        if libraries != expected:
            raise SystemExit(f"Unexpected APK native libraries: {sorted(libraries)}")
    missing = {"Lorg/gnunet/consumer/NodeLifecycle;", "Lorg/gnunet/sdk/GnunetNode;", "Lkotlin/jvm/internal/Intrinsics;"}
    with subprocess.Popen([dexdump, "-n", apk], stdout=subprocess.PIPE, text=True, errors="replace") as process:
        for line in process.stdout:
            field, _, value = line.partition(":")
            if field.strip() == "Class descriptor":
                missing.discard(value.strip().strip("'"))
        if process.wait():
            raise SystemExit("Could not inspect the consumer APK bytecode")
    if missing:
        raise SystemExit(f"Consumer APK is missing class definitions: {sorted(missing)}")


def verify_runtime_results(project):
    results = project / "build/outputs/androidTest-results/managedDevice"
    for report in results.rglob("TEST-*.xml"):
        for case in ET.parse(report).iter("testcase"):
            if (case.get("classname") == "org.gnunet.consumer.NodeLifecycleTest"
                    and case.get("name") == "restartKeepsTheOriginalPeer"
                    and all(case.find(status) is None for status in ("failure", "error", "skipped"))):
                return
    raise SystemExit("The consumer did not report a successful node lifecycle test")


def build_consumer(receipt_path, profile, targets, project, gradle, dexdump, jobs, mode):
    project = Path(project)
    receipt = json.loads(receipt_path.read_bytes())
    publication = receipt["maven"]
    with receipt_path.with_name(publication["artifact"]).open("rb") as artifact:
        if hashlib.file_digest(artifact, "sha256").hexdigest() != publication["sha256"]:
            raise SystemExit("Android Maven ZIP checksum mismatch")
        artifact.seek(0)
        shutil.copytree(FIXTURE, project)
        with zipfile.ZipFile(artifact) as archive:
            archive.extractall(project / "publication")

    command = [
        gradle, "--no-daemon", "--console", "plain", "--max-workers", jobs, "-p", str(project),
        f"-PgnunetNodeCoordinate={publication['coordinate']}",
        f"-PsdkCompile={profile['compileSdk']}", f"-PsdkMin={profile['minSdk']}",
        f"-PsdkBuildTools={profile['buildTools']}", f"-PsdkNdk={profile['ndk']}",
        "assembleDebug",
    ]
    if mode == "runtime":
        command.extend([
            "--no-build-cache", "-Pandroid.testoptions.manageddevices.emulator.gpu=swiftshader_indirect",
            "nodeSmokeDebugAndroidTest",
        ])
    subprocess.run(command, check=True)
    apks = list((project / "build/outputs/apk/debug").glob("*.apk"))
    if len(apks) != 1:
        raise SystemExit("Expected one consumer debug APK")
    verify_apk(apks[0], targets, dexdump)
    print(f"Verified Maven consumer APK: {apks[0]}")
    if mode == "runtime":
        verify_runtime_results(project)
