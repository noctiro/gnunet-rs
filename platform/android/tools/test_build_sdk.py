"""Exercise Gradle preflight ordering without downloading an Android toolchain."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from sdk_profile import PROFILE, read_profile


PUBLISH = "publishReleasePublicationToSdkRepository"


def executable(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
    path.chmod(0o700)


class GradlePreflight(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        project = self.root / "platform/android"
        tools = project / "tools"
        tools.mkdir(parents=True)
        for name in ("build-sdk.sh", "sdk_profile.py", "gradle_distribution.py"):
            shutil.copyfile(PROFILE.parent / "tools" / name, tools / name)
        self.builder = tools / "build-sdk.sh"
        (tools / "verify_aar.py").write_text(
            'import os\nwith open(os.environ["CALLS"], "a") as calls:\n    print("verify", file=calls)\n'
        )
        (project / "src").mkdir()
        for name in ("build.gradle.kts", "settings.gradle.kts", "consumer-rules.pro"):
            (project / name).touch()
        sdk = self.root / "platform/sdk"
        (sdk / "include").mkdir(parents=True)
        (sdk / "include/gnunet_node.h").touch()
        executable(sdk / "package-assets.sh", "echo 1.0")

        profile, targets = read_profile()
        self.native = ["rustc"] * len(targets)
        tools = self.root / "bin"
        executable(tools / "java", "echo 'version \"17.0\"'")
        executable(tools / "uname", 'case "$1" in -s) echo Linux;; -m) echo x86_64;; esac')
        executable(tools / "rustup", "\n".join(f"echo {target}" for target, _ in targets.values()))
        executable(tools / "cargo", '''
            echo "$1" >> "$CALLS"
            echo 'note: native-static-libs: -lc' ''')
        ndk = self.root / "ndk" / profile["ndk"]
        binaries = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
        executable(binaries / "llvm-ar", ":")
        for target, compiler in targets.values():
            executable(binaries / f"{compiler}{profile['minSdk']}-clang", ":")
            release = self.root / "rust" / target / "release"
            release.mkdir(parents=True)
            (release / "libgnunet_node_sdk.a").touch()
        (ndk / "source.properties").write_text(f"Pkg.Revision = {profile['ndk']}\n")
        executable(self.root / "cmake" / profile["cmake"] / "bin/cmake", ":")
        executable(self.root / "build-tools" / profile["buildTools"] / "aapt2", ":")
        jar = self.root / "platforms" / f"android-{profile['compileSdk']}" / "android.jar"
        jar.parent.mkdir(parents=True)
        jar.touch()

        executable(tools / "gradle", '''
            for task do :; done
            echo "$task" >> "$CALLS"
            printf '%s\\n' "$@" > "$GNUNET_ANDROID_OUTPUT/$task"
            if [ "$task" = "$FAIL_TASK" ]; then
                echo "HTTP 429 during $task"
                exit 1
            fi''')
        archive = self.root / "gradle.zip"
        with ZipFile(archive, "w") as distribution:
            distribution.write(tools / "gradle", f"gradle-{profile['gradleVersion']}/bin/gradle")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.rename(self.root / f"gradle-{digest}.zip")
        (project / PROFILE.name).write_text(PROFILE.read_text().replace(profile["gradleSha256"], digest))

    def build(self, *options, fail_task=""):
        calls = self.root / "calls"
        env = dict(PATH=f"{self.root}/bin:{os.environ['PATH']}", ANDROID_HOME=str(self.root),
                   JAVA_HOME=str(self.root), GNUNET_ANDROID_OUTPUT=str(self.root), CALLS=str(calls), FAIL_TASK=fail_task)
        result = subprocess.run(["bash", self.builder, *options], env=env, capture_output=True, text=True, timeout=15)
        if fail_task:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"HTTP 429 during {fail_task}", result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return calls.read_text().splitlines()

    def test_plugin_failure_stops_before_native_compilation(self):
        self.assertEqual(self.build("--preflight-gradle", fail_task="help"), ["help"])

    def test_preflight_and_publication_configure_the_same_project(self):
        self.assertEqual(self.build("--preflight-gradle"), ["help", *self.native, PUBLISH, "verify"])
        self.assertEqual((self.root / "help").read_text().splitlines()[:-1],
                         (self.root / PUBLISH).read_text().splitlines()[:-1])

    def test_default_build_goes_directly_to_native_compilation(self):
        self.assertEqual(self.build(), [*self.native, PUBLISH, "verify"])

    def test_publication_failure_stops_before_package_verification(self):
        self.assertEqual(self.build(fail_task=PUBLISH), [*self.native, PUBLISH])
