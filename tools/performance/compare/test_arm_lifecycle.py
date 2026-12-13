from contextlib import contextmanager, redirect_stderr
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import arm_lifecycle as comparison
from arm_daemons import RUST_TARGETS


class ArmLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(profile="arm-lifecycle", timeout=30, idle_seconds=1, sample_interval=.05,
                                    cli_runs=10, cli_warmup=3)
        self.inputs = SimpleNamespace(
            programs={role: Path(path) for role, path in {
                "c_client": "/reference/bin/gnunet-arm", "rust_client": "/rust/bin/gnunet-arm",
                "c_service": "/reference/libexec/gnunet-service-arm", "rust_service": "/rust/gnunet-service-arm",
                "c_statistics": "/reference/libexec/gnunet-service-statistics", "rust_helper": "/rust/spawn-helper",
                "c_statistics_client": "/reference/bin/gnunet-statistics",
                "hyperfine": "/timer/bin/hyperfine",
            }.items()},
            reference=SimpleNamespace(environment={"GNUNET_PREFIX": "/reference", "LD_LIBRARY_PATH": "/reference/lib"}),
        )

    def test_hyperfine_is_required_only_for_the_explicit_profile(self):
        required = ["--reference", "reference.json", "--rust-build-dir", "actors", "--output", "result"]
        with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
            comparison.arguments(required)
        self.assertIn("arm-lifecycle requires --hyperfine", errors.getvalue())
        args = comparison.arguments([*required, "--profile", "arm-on-demand"])
        self.assertEqual(args.profile, "arm-on-demand")
        self.assertIsNone(args.hyperfine)
        args = comparison.arguments([*required, "--hyperfine", "hyperfine"])
        self.assertEqual(args.profile, "arm-lifecycle")

    def test_build_binds_the_helper_to_its_own_package(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(comparison, "build") as build:
            self.assertEqual(comparison.main(["build-actors", "--output", temporary]), 0)
            actors = {call.args[0].output.stem: (call.args[0], call.kwargs["manifest"])
                      for call in build.call_args_list}
            self.assertEqual(set(actors), set(RUST_TARGETS))
            self.assertTrue(all(options.jobs is None for options, _ in actors.values()))
            self.assertEqual(actors["rust_helper"][1], "adapters/arm-client-std/Cargo.toml")
            self.assertEqual(actors["rust_helper"][0].bin, "gnunet-arm-spawn-helper")

    def test_hyperfine_groups_use_the_same_manager_and_require_a_started_child(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(comparison, "measure") as measure:
            output = Path(temporary)
            config = output / "arm.conf"
            harness = SimpleNamespace(output=output)
            comparison.measure_clients(harness, self.inputs, self.args, config, ("rust", "c"))
            _, timer, pairs, accepts = measure.call_args.args
            self.assertEqual(timer, self.inputs.programs["hyperfine"])
            self.assertEqual(list(pairs), ["rust", "c"])
            self.assertEqual(pairs["c"].argv[1:], pairs["rust"].argv[1:])
            self.assertIn(str(config), pairs["c"].argv)
            self.assertEqual(pairs["c"].environment, self.inputs.reference.environment)
            self.assertEqual(pairs["rust"].environment, {})

            stdout = output / "stdout"
            service = self.inputs.programs["c_statistics"]
            stdout.write_bytes(comparison.statistics_status(service, b"stopped"))
            self.assertFalse(accepts(stdout))
            stdout.write_bytes(comparison.statistics_status(service, b"started"))
            self.assertTrue(accepts(stdout))

    def test_lost_restart_state_prevents_cli_measurement_and_runs_owned_cleanup(self):
        ownership = []
        process = Mock(pid=42)
        probe = Mock(side_effect=[None, ValueError("persistent value was lost")])

        @contextmanager
        def children(harness):
            try:
                yield ownership
            finally:
                harness.cleanup()

        def checked(name, condition, _detail=None):
            if not condition:
                raise ValueError(name)

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "case"
            harness = Mock(env={}, check=Mock(side_effect=checked))
            harness.start.return_value = {"process": process}
            status = {"arm-list-dormant": b"stopped", "start-list": b"started", "stop-list": b"finished",
                      "restart-list": b"started"}

            def command(name, argv, *, env, timeout):
                self.assertEqual(argv[0], self.inputs.programs["c_client"])
                self.assertEqual(env["LD_LIBRARY_PATH"], self.inputs.reference.environment["LD_LIBRARY_PATH"])
                path = output / (name + ".stdout")
                path.write_bytes(comparison.statistics_status(self.inputs.programs["c_statistics"], status[name])
                                 if name in status else b"")
                return SimpleNamespace(stdout=path)

            def own(_harness, name, _stats, manager, child, handles, **_options):
                self.assertIs(manager, process)
                self.assertEqual(child, self.inputs.programs["c_statistics"])
                handle = len(handles) + 100
                handles.append((name, handle))
                return handle, handle, {"start": name}

            harness.command_logs.side_effect = command
            with (patch.object(comparison, "ArmHarness", return_value=harness),
                  patch.object(comparison, "GroupSampler"),
                  patch.object(comparison, "owned_children", side_effect=children),
                  patch.object(comparison, "observed_peer", return_value={"pid": process.pid}),
                  patch.object(comparison, "observe_managed_child", side_effect=own),
                  patch.object(comparison, "observe_retirement"),
                  patch.object(comparison, "statistics_readback", probe),
                  patch.object(comparison, "measure_clients") as cli):
                row = {}
                with self.assertRaisesRegex(ValueError, "persistent value was lost"):
                    comparison.backend(output, row, self.inputs, "rust", self.args, ("c", "rust"))
                cli.assert_not_called()

            self.assertEqual([call.kwargs["initialize"] for call in probe.call_args_list], [True, False])
            self.assertEqual(ownership, [("start", 100), ("restart", 101)])
            manager = harness.start.call_args
            self.assertEqual(manager.args[1][0], self.inputs.programs["rust_service"])
            self.assertEqual(manager.kwargs["env"]["LD_LIBRARY_PATH"], "/reference/lib")
            harness.cleanup.assert_called_once()
            self.assertNotIn("child_restart_to_checked_operation_ns", row)
            self.assertNotIn("graceful_stop_ns", row)

    def test_on_demand_checks_original_listener_and_restart_readback(self):
        self.args.profile = "arm-on-demand"
        for lost_state in (False, True):
            with self.subTest(lost_state=lost_state), tempfile.TemporaryDirectory() as temporary:
                self.check_on_demand(Path(temporary) / "case", lost_state)

    def check_on_demand(self, output, lost_state):
        row, ownership, events = {}, [], []
        processes = (Mock(pid=42), Mock(pid=43))
        service = self.inputs.programs["c_statistics"]
        value = f"{comparison.COUNTER[1]:16}\n".encode()

        @contextmanager
        def children(harness):
            try:
                yield ownership
            finally:
                harness.cleanup()

        def checked(name, condition, _detail=None):
            if not condition:
                raise ValueError(name)

        def command(name, argv, *, env, timeout):
            events.append(name)
            self.assertEqual(env["LD_LIBRARY_PATH"], self.inputs.reference.environment["LD_LIBRARY_PATH"])
            self.assertIn(output / "arm.conf", argv)
            path = output / (name + ".stdout")
            if argv[0] == self.inputs.programs["c_statistics_client"]:
                self.assertIn(name, ("initial-trigger", "restart-trigger", "initial-set", "initial-get"))
                self.assertIn("-p" if name == "initial-set" else "-q", argv)
            else:
                self.assertEqual(argv[0], self.inputs.programs["c_client"])
                self.assertNotIn("-i", argv)
            status = b"stopped" if name.endswith("list-dormant") else b"started"
            if "list" in name:
                contents = comparison.statistics_status(service, status)
            elif name == "initial-get" or (name == "restart-trigger" and not lost_state):
                contents = value
            else:
                contents = b""
            path.write_bytes(contents)
            return SimpleNamespace(stdout=path)

        def dormant(process, _stats):
            events.append(f"dormant-{process.pid}")
            return {"pid": process.pid, "inode": process.pid + 10}, []

        def inherit(process, _stats, listener, child):
            events.append(f"inherit-{process.pid}")
            self.assertEqual(listener["inode"], process.pid + 10)
            self.assertEqual(child, service)
            return process.pid + 100, {"parent": process.pid, "inode": listener["inode"]}

        harness = Mock(env={}, check=Mock(side_effect=checked))
        harness.command_logs.side_effect = command
        harness.start.side_effect = [{"process": process} for process in processes]
        with (patch.object(comparison, "ArmHarness", return_value=harness),
              patch.object(comparison, "GroupSampler") as sampler,
              patch.object(comparison, "owned_children", side_effect=children),
              patch.object(comparison, "observed_peer", side_effect=lambda _path, process, **kw: {"pid": process.pid}),
              patch.object(comparison, "listener_holders", side_effect=dormant),
              patch.object(comparison, "inherited_child", side_effect=inherit),
              patch.object(comparison, "observe_retirement") as retire,
              patch.object(comparison, "wait_for_manager_exit",
                           return_value=SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)),
              patch.object(comparison, "measure_clients") as cli):
            sampler.return_value.__enter__.return_value.end.side_effect = lambda **kw: events.append("sampled")
            if lost_state:
                with self.assertRaisesRegex(ValueError, "restart-trigger-stdout"):
                    comparison.backend(output, row, self.inputs, "rust", self.args, ("c", "rust"))
                self.assertNotIn("restart_activation_to_checked_operation_ns", row)
            else:
                comparison.backend(output, row, self.inputs, "rust", self.args, ("c", "rust"))
                self.assertIn("restart_activation_resources", row)
            cli.assert_not_called()

        harness.cleanup.assert_called_once()
        self.assertIn("START_ON_DEMAND = YES", (output / "arm.conf").read_text())
        self.assertEqual(events[events.index("dormant-42"):events.index("inherit-42") + 1],
                         ["dormant-42", "initial-trigger", "sampled", "inherit-42"])
        self.assertLess(events.index("initial-shutdown"), events.index("dormant-43"))
        self.assertEqual(ownership, [("initial-trigger", 142)] + ([] if lost_state else [("restart-trigger", 143)]))
        self.assertEqual(retire.call_count, 1 if lost_state else 2)


if __name__ == "__main__":
    unittest.main()
