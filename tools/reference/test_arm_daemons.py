"""ARM image qualification controls without launching GNUnet services."""

import copy
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from arm_activation import observe_missing_service, observe_startup_failure
from arm_daemons import ArmHarness, RUST_TARGETS, bind_cargo, image_coverage
from daemon_compare.inputs import ClientService


class ImageCoverage(unittest.TestCase):
    def setUp(self):
        self.config = Path("/comparison/C-to-Rust/arm.conf")
        self.participants = {
            "rust_service": {"path": "/native/gnunet-service-arm", "sha256": "a" * 64},
            "rust_statistics": {"path": "/native/gnunet-service-statistics", "sha256": "b" * 64},
        }
        manager, child = self.participants.values()
        manager_args = [manager["path"], "-c", str(self.config), "-L", "ERROR"]
        child_args = [child["path"], "-c", str(self.config)]

        def snapshots(participant, argv):
            ready = {"binary": {"sha256": participant["sha256"]}, "argv": argv[:]}
            return {"ready_images": ready, "pre_stop_images": copy.deepcopy(ready)}

        self.report = {
            "commands": [
                {"name": "initial-arm", "one_shot": False, "argv": manager_args, **snapshots(manager, manager_args)},
                {"name": "initial-list", "one_shot": True},
                {"name": "restarted-arm", "one_shot": False, "argv": manager_args, **snapshots(manager, manager_args)},
            ],
            "children": [{"start": name, "executable": child["path"], **snapshots(child, child_args)}
                         for name in ("initial-start", "restart-child", "restarted-start")],
        }

    def qualify(self):
        return image_coverage(self.report, self.participants, self.config, c_client=True)

    def test_matches_two_managers_and_three_owned_children_without_observing_one_shot(self):
        self.assertEqual(self.qualify(), {
            "status": "matched",
            "matched": {"initial-arm": "rust_service", "restarted-arm": "rust_service",
                        "initial-start": "rust_statistics", "restart-child": "rust_statistics",
                        "restarted-start": "rust_statistics"},
            "unobserved_one_shot": ["initial-list"],
            "failures": [],
        })

    def test_preserves_capture_failure_without_losing_other_observations(self):
        self.report["children"][0]["pre_stop_images"] = {"unavailable": "procfs permission denied"}
        self.report["children"][1]["pre_stop_images"]["argv"].append("changed")
        for phase in ("ready_images", "pre_stop_images"):
            self.report["children"][2][phase]["argv"][-1] = "/different/arm.conf"
        result = self.qualify()
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["matched"], {"initial-arm": "rust_service", "restarted-arm": "rust_service"})
        self.assertEqual(result["failures"], [
            {"name": "initial-start", "reason": "procfs permission denied"},
            {"name": "restart-child", "reason": "mapped images or arguments changed between observations"},
            {"name": "restarted-start", "reason": "managed child arguments do not select the configured service"},
        ])

    def test_capture_records_permission_failure_but_propagates_interruption(self):
        images = Mock()
        harness = ArmHarness(Path("/unused"), {}, images)
        row = {"pid": 123}
        executable = Path("/native/statistics")
        exited = Mock()
        images.capture_live.side_effect = [PermissionError("maps"), InterruptedError("cancelled")]
        harness.observe_images(row, "ready_images", executable, exited)
        self.assertEqual(row["ready_images"], {"unavailable": "maps"})
        images.capture_live.assert_called_once_with(123, executable, exited=exited, with_argv=True)
        with self.assertRaises(InterruptedError):
            harness.observe_images(row, "pre_stop_images", executable, exited)
        self.assertNotIn("pre_stop_images", row)


class CargoLogs(unittest.TestCase):
    def test_optional_logs_are_all_or_none(self):
        args = SimpleNamespace(**{role + "_build_log": None for role in RUST_TARGETS})
        report = {}
        self.assertEqual(bind_cargo(args, report, {}), {})
        self.assertNotIn("rust_build", report)
        args.rust_client_build_log = Path("/missing/cargo.jsonl")
        with self.assertRaisesRegex(ValueError, "requires Cargo logs for all three"):
            bind_cargo(args, report, {})


class StartupFailureObservation(unittest.TestCase):
    def test_missing_configuration_keeps_raw_outcome_and_distinguishes_timeout(self):
        pair = ClientService(Path("/c/gnunet-arm"), Path("/rust/gnunet-service-arm"), True,
                             {"GNUNET_PREFIX": "/c"})
        for code, timed_out, expected in ((7, False, "observed"), (-9, True, "incomplete")):
            with self.subTest(timed_out=timed_out), tempfile.TemporaryDirectory() as directory:
                output, observation = Path(directory) / "capture", {}

                def launch(argv, *, stdout, stderr, env, **_options):
                    self.assertFalse(Path(argv[2]).exists())
                    stderr.write(b"config diagnostic\n")
                    if argv[0] == pair.client:
                        self.assertEqual(argv[-1], "-I")
                        self.assertEqual(env["GNUNET_PREFIX"], "/c")
                        stdout.write(b"cli output\n")
                        process = Mock(pid=123, returncode=code)
                        process.poll.return_value = code
                        if timed_out:
                            process.wait.side_effect = [subprocess.TimeoutExpired(argv, 8), code]
                        else:
                            process.wait.return_value = code
                    else:
                        self.assertEqual(argv, [pair.service, "-c", argv[2], "-L", "ERROR"])
                        self.assertNotIn("GNUNET_PREFIX", env)
                        process = Mock(pid=124, returncode=8)
                        process.poll.return_value = process.wait.return_value = 8
                    return process

                with (patch("daemon_compare.processes.subprocess.Popen", side_effect=launch),
                      patch("daemon_compare.processes.signal_owned")):
                    observe_startup_failure(output, observation, pair)

                self.assertEqual(observation["status"], expected)
                self.assertEqual(observation["directory"], output.name)
                self.assertTrue(observation["owned_runtime_removed"])
                self.assertEqual(observation["checks"], [])
                command, daemon = observation["commands"]
                self.assertEqual(daemon["exit_code"], 8)
                self.assertEqual(command["exit_code"], code)
                self.assertEqual(command["timed_out"], timed_out)
                self.assertEqual((output / command["stdout"]).read_bytes(), b"cli output\n")
                self.assertEqual((output / command["stderr"]).read_bytes(), b"config diagnostic\n")
                self.assertEqual(observation["configurations"], {
                    "client": {"exists_before": False, "exists_after": False},
                    "daemon": {"exists_before": False, "exists_after": False},
                })

    def test_recovery_does_not_claim_that_a_replaced_listener_survived(self):
        pair = ClientService(Path("/c/gnunet-arm"), Path("/rust/gnunet-service-arm"), True, {})
        manager = Mock(pid=42)
        original = {"inode": 86, "pid": 42, "fds": [7]}
        replacement = {**original, "inode": 87}
        with tempfile.TemporaryDirectory() as directory:
            root, observation = Path(directory), {}
            harness = Mock(output=root, cleanup_errors=[], commands=[{"exit_code": 0, "timed_out": False}])
            harness.start.return_value = {"process": manager}
            with (patch("arm_activation.observed_peer", return_value={"pid": 42, "uid": 1000}),
                  patch("arm_activation.listener_holders", side_effect=[(original, []), (replacement, [])]),
                  self.assertRaisesRegex(ValueError, "changed the original dormant listener")):
                observe_missing_service(harness, observation, pair, {}, root,
                                        (Path("/rust/statistics-service"), None, Path("/c/statistics")))
            self.assertEqual(observation["dormant_before"], {**original, "children": []})
            self.assertEqual(observation["dormant_after"], {**replacement, "children": []})
            harness.command.assert_not_called()
            harness.cleanup.assert_called_once()


if __name__ == "__main__":
    unittest.main()
