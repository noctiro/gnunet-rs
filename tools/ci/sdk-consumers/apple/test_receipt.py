"""Exercise the successful Apple consumer evidence handoff."""

import hashlib
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from receipt import consumer_receipt, main, verify_link_coverage, verify_run_coverage


class Evidence(unittest.TestCase):
    def test_dirty_checkout_cannot_publish_replay_but_can_verify(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            links = root / "links"
            links.mkdir()
            (links / "profiles.tsv").write_text("macosx\tmacosx\tarm64\t\t15.5\t24F74\t12.0\t-\tpacket-tunnel\n")
            (root / "xcode.txt").write_text("Xcode 16.4\n")
            argv = ["receipt.py", directory, "--expect-link", "macosx/arm64"]
            with patch("receipt.checkout_state", return_value=("a" * 40, False)) as checkout:
                with patch.object(sys, "argv", argv):
                    main()
                    checkout.assert_not_called()
                with patch.object(sys, "argv", [*argv, "--replay-archive", "GNUnetNode.zip", "b" * 64]):
                    with self.assertRaisesRegex(SystemExit, "requires a clean source checkout"):
                        main()
                self.assertFalse((root / "consumer.json").exists())

    def test_link_and_simulator_receipts_bind_the_exported_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "GNUnetNode.zip"
            archive.write_bytes(b"distributed package")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            (root / "xcode.txt").write_text("Xcode 16.4\nBuild version 16F6\n")
            (root / "links").mkdir()
            (root / "links/profiles.tsv").write_text(
                "xrsimulator\txrsimulator\tarm64\t7\t2.5\t22O469\t2.0\t2.0\tpacket-tunnel dns-proxy\n"
                "maccatalyst\tmacosx\tarm64\t6\t15.5\t24F74\t15.0\t-\tpacket-tunnel\n"
                "macosx\tmacosx\tx86_64\t\t15.5\t24F74\t12.0\t-\tpacket-tunnel\n"
                "watchos\twatchos\tarm64_32\t4\t27.2\t24S52\t9.0\t-\t\n"
            )
            device = root / "simulator/visionos"
            device.mkdir(parents=True)
            (device / "device.json").write_text('{"platform":"visionOS"}\n')
            (device / "simulator.log").write_text("both launches completed\n")
            for stage in (1, 2):
                (device / f"simulator-receipt-{stage}.json").write_text(f'{{"stage":{stage}}}\n')
            watch_run = root / "simulator/watchos"
            watch_run.mkdir()
            (watch_run / "device.json").write_text('{"platform":"watchOS","operation":"gns-https"}\n')
            (watch_run / "simulator.log").write_text("HTTPS checks passed\n")
            (watch_run / "simulator-receipt-1.json").write_text('{"ok":true}\n')
            for profile, platform in (("macosx", "macOS"), ("maccatalyst", "Mac Catalyst")):
                host = root / "native" / profile
                host.mkdir(parents=True)
                (host / "host.json").write_text(
                    f'{{"profile":"{profile}","platform":"{platform}","arch":"x86_64"}}\n'
                )
                for stage in (1, 2):
                    (host / f"receipt-{stage}.json").write_text(f'{{"stage":{stage}}}\n')

            report = consumer_receipt(root, archive, digest, "a" * 40, True)
            self.assertEqual(report["sdk_archive"], {"name": archive.name, "sha256": digest})
            catalyst = report["link_profiles"][1]
            self.assertEqual((catalyst["profile"], catalyst["sdk"]), ("maccatalyst", "macosx"))
            macos = report["link_profiles"][2]
            self.assertEqual((macos["profile"], macos["sdk"], macos["device_families"]), ("macosx", "macosx", []))
            watch = report["link_profiles"][3]
            self.assertEqual((watch["profile"], watch["arch"], watch["device_families"]), ("watchos", "arm64_32", [4]))
            self.assertEqual(
                [(profile["minimum_os"], profile["dns_proxy_minimum_os"]) for profile in report["link_profiles"]],
                [("2.0", "2.0"), ("15.0", None), ("12.0", None), ("9.0", None)],
            )
            self.assertEqual(
                [profile["extensions"] for profile in report["link_profiles"]],
                [["packet-tunnel", "dns-proxy"], ["packet-tunnel"], ["packet-tunnel"], []],
            )
            cases = report["simulator_apps"]
            self.assertEqual([(case["device"]["platform"], len(case["launches"])) for case in cases],
                             [("visionOS", 2), ("watchOS", 1)])
            native = report["native_apps"]
            self.assertEqual([app["host"]["profile"] for app in native], ["maccatalyst", "macosx"])
            self.assertEqual([app["host"]["platform"] for app in native], ["Mac Catalyst", "macOS"])
            artifacts = [
                *(case[key] for case in cases for key in ("record", "command_log")),
                *(launch for case in cases for launch in case["launches"]),
                *(app["record"] for app in native),
                *(launch for app in native for launch in app["launches"]),
            ]
            for artifact in artifacts:
                self.assertEqual(
                    artifact["sha256"], hashlib.sha256((root / artifact["path"]).read_bytes()).hexdigest(),
                )
            (device / "simulator-receipt-2.json").unlink()
            with self.assertRaises(FileNotFoundError):
                consumer_receipt(root, archive, digest, "a" * 40, True)


class RuntimeCoverage(unittest.TestCase):
    def test_omitted_or_repeated_link_does_not_reduce_required_coverage(self):
        report = {"link_profiles": [{"profile": "watchsimulator", "arch": "arm64"}]}
        expected = [("watchsimulator", "arm64"), ("watchos", "arm64_32")]
        with self.assertRaisesRegex(ValueError, "Link probe coverage mismatch.*missing: watchos/arm64_32"):
            verify_link_coverage(report, expected)
        report["link_profiles"].append({"profile": "watchos", "arch": "arm64_32"})
        verify_link_coverage(report, expected)
        report["link_profiles"].append(report["link_profiles"][0])
        with self.assertRaisesRegex(ValueError, "Link probe coverage mismatch.*unexpected: watchsimulator/arm64"):
            verify_link_coverage(report, expected)

    def test_full_consumer_requires_every_simulator_and_mac_profile(self):
        profiles = [
            {"profile": name, "arch": "arm64"} for name in (
                "iphonesimulator", "xrsimulator", "appletvsimulator", "watchsimulator", "maccatalyst", "macosx",
            )
        ]
        simulator_apps = [
            {"device": {"platform": platform, "family": family}} for platform, family in (
                ("iOS", "iPhone"), ("visionOS", "visionOS"), ("watchOS", "watchOS"),
            )
        ]
        native_apps = [{"host": {"profile": "macosx", "arch": "arm64"}}]
        report = {"link_profiles": profiles, "simulator_apps": simulator_apps, "native_apps": native_apps}
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "Simulator probe coverage mismatch.*missing: iOS/iPad, tvOS/tvOS"):
                verify_run_coverage(report, simulator=True, native_arch="arm64")
            simulator_apps.append({"device": {"platform": "iOS", "family": "iPad"}})
            with self.assertRaisesRegex(ValueError, "Simulator probe coverage mismatch.*missing: tvOS/tvOS"):
                verify_run_coverage(report, simulator=True, native_arch="arm64")
            simulator_apps.append({"device": {"platform": "tvOS", "family": "tvOS"}})
            with self.assertRaisesRegex(ValueError, "Native probe coverage mismatch.*missing: maccatalyst/arm64"):
                verify_run_coverage(report, simulator=True, native_arch="arm64")
            native_apps.append({"host": {"profile": "maccatalyst", "arch": "arm64"}})
            verify_run_coverage(report, simulator=True, native_arch="arm64")

    def test_explicit_ipad_model_and_link_only_subsets(self):
        reports = []
        report = {
            "link_profiles": [{"profile": "iphonesimulator", "arch": "arm64"}],
            "simulator_apps": reports,
            "native_apps": [],
        }
        verify_run_coverage(report, simulator=False, native_arch=None)
        reports.append({"device": {"platform": "iOS", "family": "iPad"}})
        with patch.dict(os.environ, {
            "GNUNET_IOS_SIM_DEVICE_TYPE": "com.apple.CoreSimulator.SimDeviceType.iPad-Air",
        }, clear=True):
            verify_run_coverage(report, simulator=True, native_arch=None)
            reports.append(reports[0])
            with self.assertRaisesRegex(ValueError, "unexpected: iOS/iPad"):
                verify_run_coverage(report, simulator=True, native_arch=None)


if __name__ == "__main__":
    unittest.main()
