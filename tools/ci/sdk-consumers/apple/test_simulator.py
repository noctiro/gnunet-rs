"""Select an installed simulator using the archive's deployment target."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from run_simulator import NoCompatibleSimulator, ensure_runtime, probe_simulators, select_simulators

RUNTIME = "com.apple.CoreSimulator.SimRuntime."
DEVICE = "com.apple.CoreSimulator.SimDeviceType."


def runtime(system, version, devices, *, available=True):
    return {"identifier": RUNTIME + system + "-" + version.replace(".", "-"),
            "version": version, "isAvailable": available,
            "supportedDeviceTypes": [{"identifier": DEVICE + model} for model in devices]}


class Selection(unittest.TestCase):
    def setUp(self):
        self.inventory = [
            runtime("iOS", "18.9", ["iPhone-15"]),
            runtime("iOS", "18.10", ["iPad-Air", "iPhone-16"]),
            runtime("iOS", "26.0", ["iPhone-17", "iPad-Pro"], available=False),
            runtime("tvOS", "26.1", ["iPhone-17", "iPad-Pro"]),
            runtime("iOS", "26.2", ["iPad-Air"]),
        ]

    def test_each_family_uses_newest_compatible_ios_runtime(self):
        self.assertEqual(select_simulators(self.inventory, "18.0"), [
            ("iPhone", self.inventory[1]["identifier"], DEVICE + "iPhone-16"),
            ("iPad", self.inventory[4]["identifier"], DEVICE + "iPad-Air"),
        ])

    def test_runtime_pin_applies_to_both_families(self):
        wanted = self.inventory[1]["identifier"]
        self.assertEqual(select_simulators(self.inventory, "18.10.0", runtime_id=wanted), [
            ("iPhone", wanted, DEVICE + "iPhone-16"),
            ("iPad", wanted, DEVICE + "iPad-Air"),
        ])

    def test_explicit_model_runs_only_its_family(self):
        for family, model, runtime_index in [("iPhone", "iPhone-15", 0), ("iPad", "iPad-Air", 4)]:
            with self.subTest(model=model):
                device_type = DEVICE + model
                self.assertEqual(select_simulators(self.inventory, "18", device_type=device_type), [
                    (family, self.inventory[runtime_index]["identifier"], device_type),
                ])

    def test_missing_family_is_reported(self):
        for runtime_index, absent in [(0, "iPad"), (4, "iPhone")]:
            with self.subTest(absent=absent), self.assertRaisesRegex(ValueError, f"compatible {absent}"):
                select_simulators(self.inventory, "18", runtime_id=self.inventory[runtime_index]["identifier"])

    def test_invalid_constraints_fail(self):
        old = self.inventory[0]["identifier"]
        for minimum, wanted, model in [
            ("18.10", old, DEVICE + "iPhone-15"),
            ("18", old, DEVICE + "iPhone-16"),
            ("18", None, DEVICE + "Apple-TV"),
            ("27", None, None),
        ]:
            with self.subTest(minimum=minimum, runtime=wanted, model=model), self.assertRaises(ValueError):
                select_simulators(self.inventory, minimum, wanted, model)

    def test_visionos_uses_only_available_vision_runtimes_and_models(self):
        inventory = self.inventory + [
            runtime("xrOS", "2.9", ["Apple-Vision-Pro"]),
            runtime("xrOS", "2.10", ["iPhone-16", "Apple-Vision-Pro", "Apple-Vision-Pro-4K"]),
            runtime("xrOS", "26.0", ["Apple-Vision-Pro"], available=False),
            runtime("xrOS", "27.0", ["iPad-Air"]),
            runtime("iOS", "27.1", ["Apple-Vision-Pro"]),
        ]
        selected = inventory[-4]["identifier"]
        self.assertEqual(select_simulators(inventory, "2", platform_name="visionOS"), [
            ("visionOS", selected, DEVICE + "Apple-Vision-Pro"),
        ])
        self.assertEqual(select_simulators(
            inventory, "2.10.0", runtime_id=selected, device_type=DEVICE + "Apple-Vision-Pro-4K",
            platform_name="visionOS",
        ), [
            ("visionOS", selected, DEVICE + "Apple-Vision-Pro-4K"),
        ])
        for options in [
            {"minimum": "2.11"}, {"runtime_id": inventory[-1]["identifier"]},
            {"device_type": DEVICE + "iPad-Air"},
        ]:
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "visionOS"):
                select_simulators(inventory, platform_name="visionOS", **({"minimum": "2"} | options))

    def test_tvos_rejects_an_iphone_or_an_old_tv_runtime(self):
        inventory = self.inventory + [
            runtime("tvOS", "16.4", ["Apple-TV"]),
            runtime("tvOS", "17.1", ["Apple-TV-4K-3rd-generation"]),
            runtime("iOS", "27.0", ["Apple-TV-4K-3rd-generation"]),
        ]
        self.assertEqual(select_simulators(inventory, "17", platform_name="tvOS"), [
            ("tvOS", inventory[-2]["identifier"], DEVICE + "Apple-TV-4K-3rd-generation"),
        ])
        for options in [
            {"runtime_id": inventory[-3]["identifier"]},
            {"device_type": DEVICE + "iPhone-16"},
        ]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                select_simulators(inventory, "17", platform_name="tvOS", **options)

    def test_watchos_does_not_select_a_phone_or_an_unavailable_runtime(self):
        inventory = self.inventory + [
            runtime("watchOS", "11.4", ["iPhone-15", "Apple-Watch-Series-10"]),
            runtime("watchOS", "26.2", ["Apple-Watch-Series-11"], available=False),
        ]
        self.assertEqual(select_simulators(inventory, "9.0", platform_name="watchOS"), [
            ("watchOS", inventory[-2]["identifier"], DEVICE + "Apple-Watch-Series-10"),
        ])


class DeviceReceipt(unittest.TestCase):
    def test_device_receipt_requires_successful_probe_in_each_platform(self):
        family, runtime_id, model = "iPad", RUNTIME + "iOS-27-0", DEVICE + "iPad-Air"
        vision_model = ("visionOS", RUNTIME + "xrOS-27-0", DEVICE + "Apple-Vision-Pro")
        with TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            root = Path(directory)
            output = root / "simulator"
            for platform_name, selected, outcome in [
                ("iOS", (family, runtime_id, model), "a" * 64),
                ("visionOS", vision_model, subprocess.CalledProcessError(1, "simctl shutdown")),
            ]:
                with (
                    patch("run_simulator.prepare", return_value=(root, "app", (), [selected])),
                    patch("run_simulator.probe", side_effect=[outcome]),
                ):
                    if platform_name == "visionOS":
                        with self.assertRaisesRegex(RuntimeError, "simctl shutdown"):
                            probe_simulators(root, output, root, platform_name)
                    else:
                        probe_simulators(root, output, root, platform_name)
            self.assertEqual(json.loads((output / "ipad/device.json").read_text()), {
                "schema": 1, "platform": "iOS", "family": family,
                "runtime": runtime_id, "device_type": model, "peer": "a" * 64,
            })
            self.assertFalse((output / "visionos/device.json").exists())
            self.assertTrue((output / "visionos/simulator.log").exists())
            self.assertTrue((output / "setup.log").exists())
            self.assertTrue((output / "setup-visionos.log").exists())


class RuntimePreparation(unittest.TestCase):
    def test_missing_platform_runtime_is_installed_then_checked_again(self):
        for platform, runtime_name, models in [
            ("iOS", "iOS", ["iPhone-17", "iPad-Pro"]),
            ("visionOS", "xrOS", ["Apple-Vision-Pro"]),
            ("tvOS", "tvOS", ["Apple-TV"]),
            ("watchOS", "watchOS", ["Apple-Watch-Series-11"]),
        ]:
            inventory = json.dumps({"runtimes": [runtime(runtime_name, "26.3", models)]})
            with (
                self.subTest(platform=platform),
                patch.dict(os.environ, {}, clear=True),
                patch("run_simulator.run", side_effect=['{"runtimes": []}', "", inventory]) as run,
            ):
                ensure_runtime(io.StringIO(), platform, "26.0")
                self.assertEqual(run.call_count, 3)
                self.assertEqual(run.call_args_list[1].args[1:], (
                    "xcodebuild", "-downloadPlatform", platform, "-architectureVariant", "arm64",
                ))
                self.assertEqual(run.call_args_list[0], run.call_args_list[2])

    def test_compatible_or_explicit_runtime_does_not_trigger_a_download(self):
        inventory = json.dumps({"runtimes": [runtime("iOS", "26.3", ["iPhone-17", "iPad-Pro"])]})
        with patch.dict(os.environ, {}, clear=True), patch("run_simulator.run", return_value=inventory) as run:
            ensure_runtime(io.StringIO(), "iOS", "26.0")
            self.assertEqual(run.call_count, 1)
        with (
            patch.dict(os.environ, {"GNUNET_IOS_SIM_RUNTIME": RUNTIME + "iOS-26-4"}, clear=True),
            patch("run_simulator.run", return_value=inventory) as run,
        ):
            with self.assertRaises(NoCompatibleSimulator):
                ensure_runtime(io.StringIO(), "iOS", "26.0")
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
