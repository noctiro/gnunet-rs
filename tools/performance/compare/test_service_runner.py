"""Check that heap profiling retains normal service lifecycle and verification."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock, patch

import run
import profiles


class Readiness(unittest.TestCase):
    def test_retries_only_unadmitted_startup_and_checks_the_original_actor(self):
        deadline = time.monotonic() + 5
        actor = {"process": Mock(), "row": {"name": "cadet", "stderr": "cadet.err"}}
        check = Mock(side_effect=[run.ReadinessPending(), None])
        actor["process"].poll.return_value = None
        with patch.object(run, "connect") as connect:
            run.wait_for_operation(actor, Path("cadet.sock"), check, deadline)
            self.assertEqual(connect.call_count, 2)

        for error, exit_status, expected in ((run.ReadinessPending(), 7, RuntimeError),
                                             (ValueError("wrong bytes"), None, ValueError)):
            with self.subTest(error=error), patch.object(run, "connect") as connect:
                check.side_effect = error
                actor["process"].poll.return_value = exit_status
                with self.assertRaises(expected):
                    run.wait_for_operation(actor, Path("cadet.sock"), check, deadline)
                connect.assert_called_once()


class Allocations(unittest.TestCase):
    def test_profiles_the_primary_daemon_until_its_verified_exit(self):
        with TemporaryDirectory(dir="/tmp") as directory:
            runtime = Path(directory)
            fixture = run.PROFILES["datastore"].configure
            process, statistics = object(), object()
            events = []
            harness = Mock(output=runtime)
            harness.start.side_effect = [{"process": statistics}, {"process": process}]
            harness.finish.side_effect = lambda owned, **_: events.append(owned["process"])

            def collect(_name, _argv, child):
                self.assertEqual(events, [process, statistics])
                self.assertIs(child, process)
                return {"allocated_bytes": 3072}

            profiler = Mock()
            profiler.arguments.return_value = ["/valgrind", "/datastore"]
            profiler.environment.side_effect = lambda env: env
            profiler.collect.side_effect = collect
            workload = Mock()
            workload.before_load = None
            workload.reopen = None
            workload.exercise.side_effect = lambda _, **params: {
                "operations_completed": params["operations"], "warmup_completed": params["warmup"],
                "concurrency": params["concurrency"], "elapsed_ns": 1000,
            }
            args = SimpleNamespace(profile="datastore", timeout=10, warmup=2, operations=4,
                                   concurrency=2, hyperfine=None, retention_rounds=None)
            actors = SimpleNamespace(programs={"c_service": "/datastore", "c_statistics": "/statistics"},
                                     reference=SimpleNamespace(environment={}))
            profile = SimpleNamespace(configure=fixture, check_drained=None, reference_service=None)
            row = {}
            with patch.object(run, "connect"), patch.object(run, "GroupSampler") as sampler:
                def checked(_peer, _deadline):
                    (runtime / "0-c" / "records.db").write_bytes(run.SQLITE_MAGIC)
                workload.ready.side_effect = checked
                run.backend(harness, actors, args, profile, workload, runtime, 0, "c", row, profiler=profiler)
                sampler.assert_not_called()

        support, datastore = [call.args[1] for call in harness.start.call_args_list]
        self.assertEqual(support[0], "/statistics")
        self.assertEqual(datastore, ["/valgrind", "/datastore"])
        self.assertEqual([call.kwargs["concurrency"] for call in workload.exercise.call_args_list], [1, 2])
        self.assertEqual(row["heap"]["allocated_bytes"], 3072)
        self.assertEqual(row["load"]["2"], {"operations_completed": 4, "warmup_completed": 2, "concurrency": 2})
        self.assertNotIn("graceful_stop_ns", row)
        self.assertNotIn("startup_to_checked_operation_ns", row)


class StatisticsChurn(unittest.TestCase):
    def test_measures_equal_rounds_and_takes_quiet_checkpoints_after_connections_close(self):
        args = run.arguments(["--profile", "statistics-churn", "--reference", "reference.json", "--rust-service-build",
                              "actor.json", "--output", "results", "--operations", "8", "--warmup", "2",
                              "--concurrency", "2", "--retention-rounds", "2"])
        fixture = SimpleNamespace(endpoint=Path("statistics.sock"))
        events = []

        def load(_endpoint, *, sequence_offset, operations, warmup, concurrency, **_):
            events.append((sequence_offset, operations, warmup, concurrency))
            return {"operations_completed": operations}

        def quiet(phase, _seconds):
            events.append(phase)
            return phase

        row = {}
        run.exercise(SimpleNamespace(exercise=load), fixture, args, row, SimpleNamespace(quiet=quiet, measure=None))
        self.assertEqual(events, [(0, 8, 2, 1), (10, 8, 2, 2), "postload-idle",
                                  (20, 8, 0, 2), "retention-1-idle", (28, 8, 0, 2), "retention-2-idle"])
        self.assertEqual(row["retention_baseline"], "postload-idle")
        self.assertEqual(row["retention_rounds"]["1"]["idle_after_round"], "retention-1-idle")
        self.assertEqual(row["postload_idle_resources"], "retention-2-idle")


class Reopen(unittest.TestCase):
    def test_retires_both_original_actors_and_observes_only_reopened_group(self):
        with TemporaryDirectory(dir="/tmp") as directory:
            runtime = Path(directory)
            profile = run.PROFILES["datastore"]
            harness = Mock(output=runtime)
            actors = SimpleNamespace(programs={"c_service": "/datastore", "c_statistics": "/statistics"},
                                     reference=SimpleNamespace(environment={}))
            args = SimpleNamespace(profile="datastore", timeout=10, warmup=0, operations=4,
                                   concurrency=2, hyperfine=None, sample_interval=.05, idle_seconds=.1,
                                   retention_rounds=None)
            events, children = [], {}
            database = runtime / "0-c" / "records.db"
            journal = database.with_name(database.name + "-journal")

            def start(label, _argv, **_):
                events.append(("start", label))
                if label == "0-c-datastore-reopened":
                    journal.unlink()
                process = children[label] = object()
                return {"process": process, "label": label}

            def seed(_peer, _deadline):
                events.append("seed")
                database.write_bytes(run.SQLITE_MAGIC)
                journal.write_bytes(bytes(512))
                (database.parent / "bloomfilter").write_bytes(b"excluded")

            harness.start.side_effect = start
            harness.finish.side_effect = lambda owned, **_: events.append(("stop", owned["label"]))
            records = SimpleNamespace(seed=seed, ready=lambda *_: events.append("persisted-read"),
                                      verify=lambda *_: events.append("verify"),
                                      exercise=lambda _, **params: events.append(params["concurrency"]) or {})
            preparation = run.Preparation(harness, actors, runtime, {}, 10, 1024, 4)
            row = {}
            with (patch.object(run.datastore_ipc, "RetainedRecords", return_value=records),
                  patch.object(run.datastore_ipc, "verify_empty", lambda *_: events.append("empty")),
                  patch.object(run, "connect"), patch.object(run, "GroupSampler") as sampler,
                  profile.prepare_workload(preparation) as workload):
                run.backend(harness, actors, args, profile, workload, runtime, 0, "c", row)
                sampler.assert_called_once_with({"datastore": children["0-c-datastore-reopened"],
                                                 "statistics": children["0-c-statistics-support-reopened"]}, .05)

            self.assertIn("restart_to_checked_operation_ns", row)
            seeded = row["sqlite_footprint"]["seeded_stop"]
            final = row["sqlite_footprint"]["final_stop"]
            self.assertEqual(set(seeded["files"]), {"database", "rollback_journal"})
            self.assertEqual(seeded["sqlite_logical_bytes"], len(run.SQLITE_MAGIC) + 512)
            self.assertEqual(set(final["files"]), {"database"})
            self.assertEqual(final["sqlite_logical_bytes"], row["database_bytes_after_stop"])
            self.assertEqual(events, [
                ("start", "0-c-statistics-support"), ("start", "0-c-datastore"), "empty", "seed",
                ("stop", "0-c-datastore"), ("stop", "0-c-statistics-support"),
                ("start", "0-c-statistics-support-reopened"), ("start", "0-c-datastore-reopened"),
                "persisted-read", 1, 2, "verify",
                ("stop", "0-c-datastore-reopened"), ("stop", "0-c-statistics-support-reopened"),
            ])


class CoreLocal(unittest.TestCase):
    def test_binds_each_core_to_the_private_pils_identity_and_the_same_support_stack(self):
        with TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            harness = Mock(output=root)
            actors = SimpleNamespace(
                programs={"c_service": "/c-core", "rust_service": "/rust-core", "c_statistics": "/statistics",
                          "c_pils": "/pils", "c_identity": "/pils-client"},
                reference=SimpleNamespace(environment={"GNUNET_PREFIX": "/reference"}))
            profile = run.PROFILES["core-local"]
            args = SimpleNamespace(profile="core-local", timeout=8, warmup=0, operations=4,
                                   concurrency=2, hyperfine=None, sample_interval=.05, idle_seconds=.1,
                                   retention_rounds=None)
            report = {}
            preparation = run.Preparation(harness, actors, root, report, 8, 32_768)
            for side, primary in (("rust", "/rust-core"), ("c", "/c-core")):
                harness.reset_mock()
                services = [object(), object(), object()]
                harness.start.side_effect = [{"process": child} for child in services]
                identity = bytes([len(primary)]) * 32

                def read_identity(_harness, binary, options, *, env, **_):
                    self.assertEqual(binary, "/pils-client")
                    self.assertEqual(env["GNUNET_PREFIX"], "/reference")
                    config = options[1].read_text()
                    self.assertIn(f"UNIXPATH = {root / ('0-' + side) / 'transport.sock'}", config)
                    self.assertEqual(harness.start.call_count, 2)
                    return b"printable", identity.hex().encode("ascii")

                with (patch("profiles.read_peer", side_effect=read_identity),
                      patch.object(profiles.core_ipc, "SelfDelivery") as driver,
                      patch.object(run, "connect"),
                      patch.object(run, "GroupSampler") as sampler,
                      profile.prepare_workload(preparation) as workload):
                    driver.return_value.exercise.return_value = {}
                    run.backend(harness, actors, args, profile, workload, root, 0, side, {})
                    driver.assert_called_once_with(identity, 32_768)
                    driver.return_value.ready.assert_called_once()
                    self.assertEqual([call.args[1][0] for call in harness.start.call_args_list],
                                     ["/statistics", "/pils", primary])
                    sampler.assert_called_once_with(dict(zip(("core-local", "statistics", "pils"),
                                                              (services[2], *services[:2]), strict=True)), .05)
                    self.assertEqual([call.args[0]["process"] for call in harness.finish.call_args_list],
                                     list(reversed(services)))


class CadetLocal(unittest.TestCase):
    def test_blocked_trial_finishes_both_backends_and_checks_inputs_without_comparing(self):
        def blocked_backend(_harness, _inputs, _args, _profile, _workload, _runtime, trial, side, row, **_):
            self.assertEqual(trial, 0)
            row.update(blocker=run.MONITOR_BLOCKER, blocked_actors=[f"0-{side}-peerstore-support"])

        with TemporaryDirectory() as directory:
            output = Path(directory) / "results"
            args = run.arguments(["--profile", "cadet-local", "--reference", "ref.json", "--rust-service-build",
                                  "actor.json", "--output", str(output), "--trials", "3"])
            with (patch("execution.Inputs.load") as load, patch.object(run, "backend", side_effect=blocked_backend),
                  redirect_stderr(StringIO()), redirect_stdout(StringIO())):
                self.assertEqual(run.run(args), 1)
            load.return_value.verify.assert_called_once_with()
            report = json.loads((output / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["blocker"], run.MONITOR_BLOCKER)
        self.assertNotIn("comparison", report)
        [trial] = report["trials"]
        self.assertEqual(set(trial["backends"]), {"c", "rust"})
        self.assertIn({"name": "configurations-unchanged", "passed": True}, report["checks"])

    def test_uses_the_same_offline_c_support_stack_for_each_backend(self):
        args = run.arguments(["--profile", "cadet-local", "--reference", "ref.json", "--rust-service-build",
                              "actor.json", "--output", "results", "--payload-bytes", "32768"])
        profile = run.PROFILES[args.profile]
        roles = ("statistics", "pils", "peerstore", "core", "dht")
        actors = SimpleNamespace(programs={f"c_{role}": f"/c/{role}" for role in (*roles, "service", "identity")} |
                                 {"rust_service": "/rust/cadet"},
                                 reference=SimpleNamespace(environment={}, receipt={"kind": "test"}, upstream={}))
        with TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            for side, primary in (("c", "/c/service"), ("rust", "/rust/cadet")):
                with self.subTest(side=side):
                    harness = Mock(output=root)
                    helpers = [{"process": Mock(poll=Mock(return_value=None)), "row": {"name": role}}
                               for role in (*roles, primary)]
                    harness.start.side_effect = helpers
                    report = {"settings": {}}
                    preparation = run.Preparation(harness, actors, root, report, args.timeout, args.payload_bytes)
                    with (patch.object(profiles, "read_peer", return_value=(b"peer", b"1a" * 32)),
                          patch.object(profiles.cadet_ipc, "LocalChannels") as driver,
                          patch.object(run, "connect"), patch.object(run, "GroupSampler"),
                          profile.prepare_workload(preparation) as workload):
                        driver.return_value.exercise.return_value = {}
                        run.backend(harness, actors, args, profile, workload, root, 0, side, {})

                    driver.assert_called_once_with(bytes([0x1a]) * 32, 32768)
                    fixture = root / f"0-{side}"
                    harness.ready_peerstore.assert_called_once_with(helpers[2], fixture / "peerstore.sock")
                    self.assertNotIn(helpers[2], [call.args[0] for call in harness.ready.call_args_list])
                    self.assertTrue(all(call.kwargs["cwd"] == fixture for call in harness.start.call_args_list))
                    driver.return_value.ready.assert_called_once()
                    self.assertEqual([call.args[1][0] for call in harness.start.call_args_list],
                                     [*(f"/c/{role}" for role in roles), primary])
                    conf = (fixture / "cadet.conf").read_text()
                    self.assertIn("[dhtu-gnunet]\nENABLED = YES", conf)
                    self.assertIn("[dhtu-ip]\nENABLED = NO", conf)
                    self.assertIn("USE_INCLUDED_HELLOS = NO", conf)
