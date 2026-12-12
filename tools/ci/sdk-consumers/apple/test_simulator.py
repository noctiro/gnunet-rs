"""Select an installed simulator using the archive's deployment target."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from run_simulator import (
    NoCompatibleSimulator, Probe, RECEIPT_TIMEOUT, ensure_runtime, launch, probe, probe_simulators, select_simulators,
    simulator_device, simulator_workspace,
)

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

    def test_visionos_prefers_sdk_minor_unless_pinned_or_incompatible(self):
        inventory = [runtime("xrOS", release, ["Apple-Vision-Pro"]) for release in ("27.0", "27.0.1", "27.2")]
        latest = inventory[-1]["identifier"]
        for minimum, pin, expected in [("2", None, inventory[1]["identifier"]), ("2", latest, latest),
                                       ("27.1", None, latest)]:
            with self.subTest(minimum=minimum, pin=pin):
                selected = select_simulators(inventory, minimum, pin, platform_name="visionOS", sdk_version="27.0")
                self.assertEqual(selected, [("visionOS", expected, DEVICE + "Apple-Vision-Pro")])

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


class LaunchReceipt(unittest.TestCase):
    def test_launch_requires_a_fresh_receipt_and_retires_the_app(self):
        for publishes in [True, False]:
            with self.subTest(publishes=publishes), TemporaryDirectory() as directory:
                root = Path(directory)
                log = io.StringIO()
                commands = []

                def simctl(_log, command, *args, timeout):
                    commands.append(command)
                    if command == "launch":
                        self.assertEqual(args[:2], (
                            f"--stdout={root / 'simulator-app-1.stdout.log'}",
                            f"--stderr={root / 'simulator-app-1.stderr.log'}",
                        ))
                        if publishes:
                            token = args[args.index("--gnunet-https-probe") + 1]
                            (root / f"gnunet-https-{token}.json").write_text(json.dumps({
                                "token": token, "ok": True,
                            }), encoding="utf-8")

                with (
                    patch("run_simulator.run", side_effect=simctl),
                    patch("run_simulator.time.monotonic", side_effect=[0, 1 if publishes else RECEIPT_TIMEOUT]),
                ):
                    if publishes:
                        launch(log, root, (), "device", "app", root, Probe.HTTPS, "origin", 1)
                    else:
                        with self.assertRaisesRegex(TimeoutError, "did not publish a receipt"):
                            launch(log, root, (), "device", "app", root, Probe.HTTPS, "origin", 1)
                self.assertEqual(commands, ["launch", "terminate"])
                self.assertEqual((root / "simulator-receipt-1.json").exists(), publishes)


class DeviceReceipt(unittest.TestCase):
    def test_visionos_retries_only_a_retired_install_timeout_with_a_fresh_transcript(self):
        selected = ("visionOS", RUNTIME + "xrOS-27-0", DEVICE + "Apple-Vision-Pro")
        simctl = ("xcrun", "simctl", "--set", "Devices")
        for operation, retired, retry in [("install", True, True), ("install", False, False),
                                          ("bootstatus", True, False)]:
            with self.subTest(operation=operation, retired=retired), TemporaryDirectory() as directory:
                root = Path(directory)
                pending = set()
                workspaces = []

                def run_probe(log, output, staged, bundle, command, family, runtime_id, model, scratch, mode, owned):
                    workspaces.append(scratch)
                    if len(workspaces) == 1:
                        log.write("first attempt")
                        if not retired:
                            owned.add("GNUnet visionOS")
                        raise subprocess.TimeoutExpired((*command, operation, "device"), 300)
                    log.write("second attempt")
                    return "a" * 64

                with (patch("run_simulator.prepare", return_value=(root, "app", simctl, [selected])),
                      patch("run_simulator.probe", side_effect=run_probe),
                      redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                    if retry:
                        probe_simulators(root, root / "logs", root, "visionOS", pending)
                    else:
                        with self.assertRaisesRegex(RuntimeError, operation):
                            probe_simulators(root, root / "logs", root, "visionOS", pending)
                logs = root / "logs/visionos"
                self.assertEqual((logs / "device.json").exists(), retry)
                self.assertEqual(len(workspaces), 2 if retry else 1)
                if retry:
                    self.assertNotEqual(*workspaces)
                    self.assertEqual((logs / "install-timeout.log").read_text(), "first attempt")
                    self.assertEqual((logs / "simulator.log").read_text(), "second attempt")

    def test_install_timeout_captures_diagnostics_before_retirement_without_masking_failure(self):
        device = "11111111-1111-1111-1111-111111111111"
        for family, install, shutdown in [("visionOS", 300, 240), ("iPhone", 120, 120)]:
            with self.subTest(family=family), TemporaryDirectory() as directory:
                root = Path(directory)
                system = root / "Library/Logs/CoreSimulator" / device / "system.log"
                system.parent.mkdir(parents=True)
                system.write_bytes(b"a" * 65536 + b"end")
                pending = set()
                failure = subprocess.TimeoutExpired("install", install)
                with (patch("run_simulator.Path.home", return_value=root),
                      patch("run_simulator.run", side_effect=[device, "", failure, OSError(),
                                                             subprocess.TimeoutExpired("spawn", 10), "", ""]) as run,
                      self.assertRaises(subprocess.TimeoutExpired) as raised):
                    probe(io.StringIO(), root, root / "Consumer.app", "app", (), family, "runtime", "model",
                          root / "scratch", Probe.LIFECYCLE, pending)
                self.assertIs(raised.exception, failure)
                self.assertFalse(pending)
                self.assertEqual((root / "system-tail.log").read_bytes(), b"a" * 65533 + b"end")
                self.assertEqual([(call.args[1], call.kwargs["timeout"]) for call in run.call_args_list], [
                    ("create", 120), ("bootstatus", 240), ("install", install), ("list", 10), ("spawn", 10),
                    ("shutdown", shutdown), ("delete", 120),
                ])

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
                            probe_simulators(root, output, root, platform_name, set())
                    else:
                        probe_simulators(root, output, root, platform_name, set())
            self.assertEqual(json.loads((output / "ipad/device.json").read_text()), {
                "schema": 1, "platform": "iOS", "family": family,
                "runtime": runtime_id, "device_type": model, "peer": "a" * 64,
            })
            self.assertFalse((output / "visionos/device.json").exists())
            self.assertTrue((output / "visionos/simulator.log").exists())
            self.assertTrue((output / "setup.log").exists())
            self.assertTrue((output / "setup-visionos.log").exists())


class SimulatorRetirement(unittest.TestCase):
    def test_failed_removal_preserves_original_probe_error_and_device_set(self):
        with TemporaryDirectory() as directory:
            scratch = Path(directory) / "private"
            scratch.mkdir()
            log = io.StringIO()
            with (
                patch("run_simulator.mkdtemp", return_value=str(scratch)),
                patch("run_simulator.run", side_effect=[
                    "8BF2F607-B8A3-4731-9862-EE32588FC654", "",
                    subprocess.TimeoutExpired("delete", 120),
                ]),
                redirect_stderr(io.StringIO()) as stderr,
                self.assertRaisesRegex(TimeoutError, "app install"),
            ):
                with simulator_workspace() as (root, pending):
                    with simulator_device(log, (), "GNUnet visionOS", "model", "runtime", pending):
                        (root / "Devices").mkdir()
                        raise TimeoutError("app install timed out")
            self.assertTrue((scratch / "Devices").is_dir())
            self.assertIn("Simulator delete", log.getvalue())
            self.assertIn(str(scratch), stderr.getvalue())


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
