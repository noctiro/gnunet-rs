"""Replay a downloaded CI matrix without native SDKs or simulator processes."""

from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
from subprocess import CompletedProcess, TimeoutExpired, run
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from artifacts import LOG_BYTES, METADATA_BYTES
from receipt import consumer_receipt, receipt_bytes
from replay import ARTIFACT_PREFIX, verify_downloads
from run_simulator import PROBE_STATE, Probe, launch
from test_lifecycle import listening_inventory


REVISION = "a" * 40
LINKS = {
    "ios": (("iphoneos", "arm64"), ("iphonesimulator", "arm64"), ("iphonesimulator", "x86_64")),
    "visionos": (("xros", "arm64"), ("xrsimulator", "arm64")),
    "tvos": (("appletvos", "arm64"), ("appletvsimulator", "arm64")),
    "watchos": (("watchsimulator", "arm64"), ("watchos", "arm64_32"), ("watchos", "arm64")),
    **{f"mac-{arch}": tuple((name, arch) for name in ("maccatalyst", "macosx", "macos-system-extension"))
       for arch in ("arm64", "x86_64")},
}
SIMULATOR = {
    "ios": ("iOS", ("iPhone", "iPad")),
    "visionos": ("visionOS", ("visionOS",)),
    "tvos": ("tvOS", ("tvOS",)),
    "watchos": ("watchOS", ("watchOS",)),
}
PEER = "b" * 64
INSTANCE = "12345678-ABCD-1234-ABCD-1234567890AB"
DEVICES = "/private/tmp/gnunet sim/Devices"
BUNDLE = "org.gnunet.sdk.link-probe"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def launch_record(path, token, *, https=False, outbound=False):
    report = {"token": token, "ok": True}
    if not https:
        report.update(peer=PEER, listeners=[] if outbound else listening_inventory())
    path.write_text(json.dumps(report) + "\n")


def simulator_records(output, platform, family, https):
    model = {"iPhone": "iPhone-17", "iPad": "iPad-Air", "visionOS": "Apple-Vision-Pro",
             "tvOS": "Apple-TV-4K", "watchOS": "Apple-Watch-Series-10"}[family]
    runtime_name = "xrOS" if platform == "visionOS" else platform
    device_type = f"com.apple.CoreSimulator.SimDeviceType.{model}"
    runtime = f"com.apple.CoreSimulator.SimRuntime.{runtime_name}-26-0"
    report = {"schema": 1, "platform": platform, "family": family, "device_type": device_type, "runtime": runtime}
    report.update({"operation": "gns-https"} if https else {"peer": PEER})
    (output / "device.json").write_text(json.dumps(report))
    transcript = io.StringIO()
    simctl = ("xcrun", "simctl", "--set", DEVICES)

    def log_command(*args):
        print("$ " + shlex.join((*simctl, *args)), file=transcript)

    def subprocess_run(args, **kwargs):
        if args[4] == "launch":
            token = args[-3]
            launch_record(state / f"gnunet-{mode.value}-{token}.json", token, https=https)
            if family == "iPhone" and stage == 1:
                raise TimeoutExpired(args, kwargs["timeout"])
            if https:
                for name, status in (("record", 200), ("empty", 200), ("missing", 404)):
                    print(f'GNS HTTPS: "GET /gns/{name}.gnu?record_type=A HTTP/1.1" {status} -', file=transcript)
        return CompletedProcess(args, 0, "")

    log_command("create", f"GNUnet {family}", device_type, runtime)
    print(INSTANCE, file=transcript)
    log_command("bootstatus", INSTANCE, "-b")
    log_command("install", INSTANCE, "/private/tmp/GNUnet Consumer.app")
    log_command("get_app_container", INSTANCE, BUNDLE, "data")
    with (TemporaryDirectory() as container, patch("run_simulator.subprocess.run", side_effect=subprocess_run),
          redirect_stderr(io.StringIO())):
        print(container, file=transcript)
        state = Path(container).joinpath(*PROBE_STATE)
        state.mkdir(parents=True)
        if https:
            log_command("keychain", INSTANCE, "add-root-cert", "/private/tmp/test root.pem")
        mode = Probe.HTTPS if https else Probe.LIFECYCLE
        argument = "https://127.0.0.1:14759" if https else "/private/tmp/gnunet"
        for stage in range(1, 2 if https else 3):
            launch(transcript, output, simctl, INSTANCE, BUNDLE, state, mode, argument, stage, family=family)
    log_command("shutdown", INSTANCE)
    log_command("delete", INSTANCE)
    (output / "simulator.log").write_text(transcript.getvalue())


class Replay(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.downloads = Path(temp.name)
        self.node = self.downloads / "GNUnetNode.zip"
        self.watch = self.downloads / "GNUnetGNSClient.zip"
        self.node.write_bytes(b"distributed Node archive")
        self.watch.write_bytes(b"distributed GNS client archive")
        self.digests = {}
        for job, keys in LINKS.items():
            root = self.bundle(job)
            links = root / "links"
            links.mkdir(parents=True)
            (root / "xcode.txt").write_text("Xcode 26.3\nBuild version 17C529\n")
            rows = []
            for profile, arch in keys:
                rows.append(f"{profile}\t{profile}\t{arch}\t\t26.3\t23E100\t12.0\t-\t\n")
            (links / "profiles.tsv").write_text("".join(rows))
            if job in SIMULATOR:
                platform, families = SIMULATOR[job]
                (root / "simulator").mkdir()
                for family in families:
                    output = root / "simulator" / family.lower()
                    output.mkdir()
                    simulator_records(output, platform, family, https=job == "watchos")
            else:
                for profile in ("macosx", "maccatalyst"):
                    output = root / "native" / profile
                    output.mkdir(parents=True)
                    (output / "host.json").write_text(json.dumps({
                        "profile": profile, "arch": job[4:], "version": "26.0", "peer": PEER,
                        "platform": "macOS" if profile == "macosx" else "Mac Catalyst",
                    }))
                    for stage in (1, 2):
                        launch_record(output / f"receipt-{stage}.json", str(stage) * 32, outbound=stage == 2)
            self.stamp(job)

    def bundle(self, job):
        return self.downloads / (ARTIFACT_PREFIX + job)

    def stamp(self, job, *, revision=REVISION, clean=True):
        archive = self.watch if job == "watchos" else self.node
        root = self.bundle(job)
        raw = receipt_bytes(consumer_receipt(root, archive, digest(archive.read_bytes()), revision, clean))
        (root / "consumer.json").write_bytes(raw)
        self.digests[job] = digest(raw)

    def replay(self, *, revision=REVISION, pairs=None, source=(REVISION, True)):
        if pairs is None:
            pairs = self.digests.items()
        with patch("replay.checkout_state", return_value=source):
            return verify_downloads(self.downloads, revision, self.node, self.watch, pairs)

    def test_replays_original_matrix_without_local_simulator_overrides(self):
        with patch.dict(os.environ, {"GNUNET_IOS_SIM_DEVICE_TYPE": "broken local override"}):
            self.assertEqual(self.replay(), {file.name: digest(file.read_bytes()) for file in (self.node, self.watch)})

    def test_live_check_requires_runtime_results_without_exporting_a_receipt(self):
        job = "mac-arm64"
        root = self.bundle(job)
        receipt = root / "consumer.json"
        receipt.unlink()
        (root / "xcode.txt").unlink()
        args = [sys.executable, "-B", Path(__file__).with_name("receipt.py"), root, "--native-arch", "arm64"]
        for key in LINKS[job]:
            args.extend(("--expect-link", "/".join(key)))
        run(args, check=True, capture_output=True)
        self.assertFalse(receipt.exists())

        (root / "native/maccatalyst/receipt-2.json").unlink()
        failed = run(args, capture_output=True, text=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("receipt-2.json", failed.stderr)

    def test_rejects_missing_duplicate_and_unknown_jobs(self):
        with self.assertRaisesRegex(ValueError, "Missing original CI summary SHA-256 for: ios"):
            self.replay(pairs=[pair for pair in self.digests.items() if pair[0] != "ios"])
        with self.assertRaisesRegex(ValueError, "one original CI summary SHA-256 for job 'ios'"):
            self.replay(pairs=[*self.digests.items(), ("ios", self.digests["ios"])])
        self.bundle("tvos").rename(self.bundle("wrong-platform"))
        with self.assertRaisesRegex(ValueError, "missing: tvos; unexpected: wrong-platform"):
            self.replay()

    def test_rejects_mislabeled_mac_jobs_even_with_matching_summary_digests(self):
        temp = self.downloads / "swap"
        self.bundle("mac-arm64").rename(temp)
        self.bundle("mac-x86_64").rename(self.bundle("mac-arm64"))
        temp.rename(self.bundle("mac-x86_64"))
        self.digests["mac-arm64"], self.digests["mac-x86_64"] = self.digests["mac-x86_64"], self.digests["mac-arm64"]
        with self.assertRaisesRegex(ValueError, "mac-arm64: Link probe coverage mismatch"):
            self.replay()

    def test_candidate_revision_clean_check_and_archive_digest_are_required(self):
        with self.assertRaisesRegex(ValueError, "full lowercase candidate"):
            self.replay(revision="ABC")
        with self.assertRaisesRegex(ValueError, "must use the candidate checkout"):
            self.replay(source=("b" * 40, True))
        with self.assertRaisesRegex(ValueError, "requires a clean candidate checkout"):
            self.replay(source=(REVISION, False))
        with self.assertRaisesRegex(ValueError, "ios: Consumer receipt does not match the candidate"):
            self.replay(revision="b" * 40, source=("b" * 40, True))
        self.stamp("ios", clean=False)
        with self.assertRaisesRegex(ValueError, "ios: Consumer receipt does not match the candidate"):
            self.replay()
        self.stamp("ios")
        self.watch.write_bytes(self.node.read_bytes())
        with self.assertRaisesRegex(ValueError, "watchos: Consumer receipt does not match the candidate, archive"):
            self.replay()

    def test_rejects_tampered_receipts_referenced_bytes_and_missing_xcode(self):
        root = self.bundle("ios")
        original = root / "consumer.json"
        text = original.read_bytes()
        original.write_bytes(text + b" ")
        with self.assertRaisesRegex(ValueError, "ios: .*original CI summary SHA-256"):
            self.replay()
        original.write_bytes(text)
        log = root / "simulator/iphone/simulator.log"
        initial_log = log.read_bytes()
        log.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "ios: .*retained evidence"):
            self.replay()
        log.write_bytes(initial_log)
        (root / "xcode.txt").unlink()
        with self.assertRaisesRegex(ValueError, "ios: .*xcode.txt"):
            self.replay()

    def test_missing_ipad_fails_even_when_local_override_selects_iphone(self):
        original = self.bundle("ios") / "simulator/ipad"
        original.rename(self.downloads / "ipad-removed")
        self.stamp("ios")
        with patch.dict(os.environ, {"GNUNET_IOS_SIM_DEVICE_TYPE": "com.apple.CoreSimulator.SimDeviceType.iPhone-17"}):
            with self.assertRaisesRegex(ValueError, "ios: .*missing: iOS/iPad"):
                self.replay()

    def test_rejects_indirect_artifacts_and_data_over_limits(self):
        log = self.bundle("ios") / "simulator/iphone/simulator.log"
        log.unlink()
        log.symlink_to(self.node)
        with self.assertRaisesRegex(ValueError, "ios: Expected a regular Apple SDK artifact"):
            self.replay()
        log.unlink()
        with log.open("wb") as stream:
            stream.truncate(LOG_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "ios: .*at most"):
            self.replay()

    def test_digest_bound_launches_still_require_valid_lifecycle_semantics(self):
        job = "mac-arm64"
        launch = self.bundle(job) / "native/macosx/receipt-2.json"
        for report, expected in (({}, "missing or unexpected token"),
                                 ({"token": "2" * 32, "ok": True, "peer": PEER,
                                   "listeners": listening_inventory()}, "unexpected listener inventory")):
            with self.subTest(expected=expected):
                launch.write_text(json.dumps(report))
                self.stamp(job)
                with self.assertRaisesRegex(ValueError, f"{job}: .*{expected}"):
                    self.replay()

    def test_digest_bound_simulator_transcript_requires_original_launch_and_cleanup(self):
        trace = self.bundle("ios") / "simulator/iphone/simulator.log"
        original = trace.read_text()
        token = json.loads(trace.with_name("simulator-receipt-1.json").read_bytes())["token"]
        for changed, expected in (
            (original.replace("--stdout=", "--console="), "original simulator application and probe"),
            (original.replace("/Library/Caches/gnunet-probe-state", "/another-state"),
             "original app state directory"),
            (original.replace(token, "f" * 32), "missing or unexpected token"),
            ("\n".join(line for line in original.splitlines() if " delete " not in line),
             "Expected simulator delete"),
        ):
            with self.subTest(expected=expected):
                trace.write_text(changed)
                self.stamp("ios")
                with self.assertRaisesRegex(ValueError, f"ios: .*{expected}"):
                    self.replay()

    def test_digest_bound_watch_run_cannot_substitute_a_different_https_request(self):
        trace = self.bundle("watchos") / "simulator/watchos/simulator.log"
        trace.write_text(trace.read_text().replace("missing.gnu", "cancelled.gnu"))
        self.stamp("watchos")
        with self.assertRaisesRegex(ValueError, "watchos: .*loopback GNS HTTPS cases"):
            self.replay()
        receipt = self.bundle("ios") / "consumer.json"
        with receipt.open("wb") as stream:
            stream.truncate(METADATA_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "ios: .*at most"):
            self.replay()


if __name__ == "__main__":
    unittest.main()
