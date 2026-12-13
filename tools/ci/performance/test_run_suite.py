"""Check that a failed measurement does not suppress independent comparisons."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dht_cases import compare as compare_dht
from matrix import matrix
from peer_cases import UNCORKED
from run_suite import main, run_and_summarize, run_job


LINUX = {"system": "Linux", "machine": "x86_64", "name": "linux", "runner": "linux",
         "target": "x86_64-unknown-linux-gnu"}


def arguments(workload, suite, *, hyperfine="/test/hyperfine"):
    [job] = [job for job in matrix(workload, {"include": [LINUX]})["include"] if job["suite"] == suite]
    return SimpleNamespace(job=job, workload=workload, output=Path("out"), reference=Path("c-build.json"),
                           hyperfine=hyperfine, valgrind=None, jobs=2)


class WorkloadEntry(unittest.TestCase):
    def test_invalid_jobs_rejected_before_planning_or_creating_output(self):
        with TemporaryDirectory() as scratch, patch("run_suite.local_jobs") as plan:
            output = Path(scratch) / "results"
            for value in ("0", "-1", "bad"):
                with self.subTest(value=value), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    main(["base32", "--jobs", value, "--reference", __file__, "--output", str(output)])
                self.assertEqual(error.exception.code, 2)
            plan.assert_not_called()
            self.assertFalse(output.exists())

    def test_no_jobs_override_leaves_cargo_settings_untouched(self):
        job = arguments("base32", "cli").job
        for inherited in (None, "4"):
            with (self.subTest(inherited=inherited), TemporaryDirectory() as scratch, patch.dict(os.environ),
                  patch("run_suite.local_jobs", return_value=[job]), patch("run_suite.record_host"),
                  patch("commands.subprocess.run", return_value=CompletedProcess([], 1)) as run,
                  redirect_stdout(StringIO())):
                if inherited is None:
                    os.environ.pop("CARGO_BUILD_JOBS", None)
                else:
                    os.environ["CARGO_BUILD_JOBS"] = inherited
                self.assertEqual(main(["base32", "--reference", __file__, "--hyperfine", "timer",
                                       "--output", str(Path(scratch) / "results")]), 1)
                self.assertIsNone(run.call_args.kwargs.get("env"))
                self.assertEqual(os.environ.get("CARGO_BUILD_JOBS"), inherited)

    def test_plan_needs_no_receipt_and_creates_no_output(self):
        job = arguments("tcp-paced", "peers").job
        with (TemporaryDirectory() as scratch, patch("run_suite.local_jobs", return_value=[job]),
              redirect_stdout(StringIO()) as text):
            output = Path(scratch) / "unused"
            self.assertEqual(main(["tcp-paced", "--plan", "--output", str(output)]), 0)
            self.assertFalse(output.exists())
            self.assertIn("--with-peer-tcp", text.getvalue())
            self.assertIn(job["reports"], text.getvalue())

    def test_local_all_isolates_results_and_continues_after_failure(self):
        jobs = [arguments("all", name).job for name in ("cli", "peers")]
        with (TemporaryDirectory() as scratch, patch("run_suite.local_jobs", return_value=jobs),
              patch("run_suite.run_and_summarize", side_effect=[False, True]) as run,
              patch.dict(os.environ, GNUNET_REFERENCE_BUILD=__file__), redirect_stdout(StringIO())):
            output = Path(scratch) / "new results"
            options = ["all", "--output", str(output), "--jobs", "3", "--hyperfine", "timer", "--valgrind", "heap"]
            self.assertEqual(main(options), 1)
            cli, peers = [call.args[0] for call in run.call_args_list]
            self.assertEqual((cli.output, peers.output), (output / "cli", output / "peers"))
            self.assertEqual((cli.jobs, peers.jobs), (3, 3))
            self.assertEqual(cli.reference, Path(__file__))
            self.assertEqual((cli.hyperfine, cli.valgrind), ("timer", None))
            self.assertEqual((peers.hyperfine, peers.valgrind), (None, "heap"))
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                main(options)

    def test_missing_reference_stops_before_build(self):
        with (patch("run_suite.local_jobs", return_value=[arguments("base32", "cli").job]),
              patch.dict(os.environ, GNUNET_REFERENCE_BUILD=""), redirect_stderr(StringIO()) as error,
              self.assertRaises(SystemExit)):
            main(["base32"])
        self.assertIn("--reference", error.getvalue())

    def test_explicit_ci_job_keeps_empty_tools_and_original_output(self):
        job = arguments("ecc", "cli").job
        with patch("run_suite.run_and_summarize", return_value=True) as run:
            self.assertEqual(main(["--job", json.dumps(job), "--workload", "ecc", "--jobs", "2",
                                   "--reference", "receipt", "--output", "ci results",
                                   "--hyperfine", "", "--valgrind", ""]), 0)
        args = run.call_args.args[0]
        self.assertEqual((args.job, args.workload, args.output), (job, "ecc", Path("ci results")))
        self.assertEqual(args.jobs, 2)
        self.assertEqual((args.hyperfine, args.valgrind), ("", ""))


class SuiteExecution(unittest.TestCase):
    def test_job_limit_reaches_every_rust_builder_without_changing_parent(self):
        builders = {
            "cli": ["cli_cases.py"], "ipc": ["local_ipc.py", "build_actor.py"], "fs": ["fs_cases.py"],
            "arm": ["arm_lifecycle.py"], "gns": ["gns_local.py"],
            "dht": ["build_actor.py", "build_actor.py"], "peers": ["build_actor.py", "build_actor.py"],
        }
        for suite, expected in builders.items():
            with (self.subTest(suite=suite), patch.dict(os.environ, CARGO_BUILD_JOBS="4"),
                  patch("commands.shutil.which", return_value="/usr/bin/python3"), redirect_stdout(StringIO()),
                  patch("commands.subprocess.run", return_value=CompletedProcess([], 0)) as run):
                self.assertTrue(run_job(arguments("all", suite)))
                self.assertEqual(os.environ["CARGO_BUILD_JOBS"], "4")
                builds = []
                for call in run.call_args_list:
                    if (env := call.kwargs.get("env")) is not None:
                        self.assertEqual(env["CARGO_BUILD_JOBS"], "2")
                        self.assertNotIn("--jobs", call.args[0])
                        builds.append(call.args[0][2].name)
                self.assertEqual(builds, expected)

    def test_dht_cases_share_one_driver_and_continue_after_a_failed_case(self):
        codes = iter((0, 1, 0, 0, 0))

        def invoke(argv, **_options):
            if "--c-driver-build" not in argv:
                build = argv[argv.index("--output") + 1]
                build.mkdir()
                for name in ("build-result.json", "compile.log", "dht-cache-traffic"):
                    (build / name).touch()
            else:
                driver = argv[argv.index("--c-driver-build") + 1]
                self.assertTrue(driver.with_name("dht-cache-traffic").is_file())
            return CompletedProcess(argv, next(codes))

        with TemporaryDirectory() as scratch:
            output = Path(scratch)
            args = SimpleNamespace(workload="all", output=output, reference=Path("c-build.json"),
                                   rust_service_build=Path("dht.json"), rust_pils_build=Path("pils.json"))
            with patch("commands.subprocess.run", side_effect=invoke) as run, patch("builtins.print"):
                self.assertEqual(compare_dht(args), 1)
            build, *cases = [call.args[0] for call in run.call_args_list]
            self.assertEqual({path.name for path in (output / "build/dht-cache-traffic").iterdir()},
                             {"build-result.json", "compile.log"})
        self.assertEqual(build[2], "dht")
        self.assertEqual(build[5].name, "build_dht_cache_traffic.py")
        driver = build[build.index("--output") + 1] / "build-result.json"
        self.assertFalse(driver.parent.exists())
        self.assertEqual([case[-1].name for case in cases],
                         ["dht-cache-heap", "dht-cache-memory", "dht-cache-temporary", "dht-put-get-heap"])
        for case in cases:
            self.assertEqual(case[2], "dht")
            self.assertEqual(case[case.index("--c-driver-build") + 1], driver)

    def test_ipc_and_first_resolver_failure_still_run_second_resolver_case(self):
        with patch("run_suite.run", side_effect=[False, True, False, True]) as run:
            self.assertFalse(run_job(arguments("ipc", "ipc")))
        ipc, build, forward, reverse = run.call_args_list
        self.assertEqual(ipc.args[0].name, "local_ipc.py")
        self.assertIn("gnunet-service-resolver", build.args)
        self.assertIn(Path("out/resolver"), forward.args)
        self.assertIn(Path("out/resolver-dns"), reverse.args)
        self.assertEqual(forward.kwargs, reverse.kwargs)
        self.assertEqual(reverse.kwargs["network"], "resolver")

    def test_missing_timer_leaves_delegated_gns_eligible(self):
        errors = StringIO()
        with redirect_stderr(errors), patch("run_suite.run", return_value=True) as run:
            self.assertFalse(run_job(arguments("all", "gns", hyperfine="")))
        build, delegated = run.call_args_list
        self.assertEqual(build.args[1], "build-actors")
        self.assertNotIn("--with-cli", build.args)
        self.assertIn("gns-delegated", delegated.args)
        self.assertNotIn("--hyperfine", delegated.args)
        self.assertEqual(delegated.kwargs["network"], "gns_local")
        self.assertIn("gns-local requires Hyperfine", errors.getvalue())

    def test_failed_suite_without_measurements_has_no_summary(self):
        args = arguments("ecc", "cli")
        with TemporaryDirectory() as scratch:
            args.output = Path(scratch)
            summary = args.output / "summary.md"
            summary.write_text("stale summary", encoding="utf-8")
            with patch("run_suite.run_job", return_value=False):
                self.assertFalse(run_and_summarize(args))
            self.assertFalse(summary.exists())

    def test_successful_suite_still_requires_every_measurement(self):
        args = arguments("ecc", "cli")
        with TemporaryDirectory() as scratch:
            args.output = Path(scratch)
            with patch("run_suite.run_job", return_value=True):
                self.assertFalse(run_and_summarize(args))
            report = (args.output / "summary.md").read_text(encoding="utf-8")
        self.assertIn("ecc-1: No result file", report)
        self.assertIn("ecc-1024: No result file", report)

    def test_uncorked_case_checks_coverage_without_replaying_process_diagnostics(self):
        args = arguments("tcp-peers", "peers")
        name = "peer-tcp-rust-uncorked"
        settings = {"family": "both", "transport": "tcp", "trials": 1, "warmup": 256, "window": 16,
                    "timeout": 150, "operations": 12000, "payload_bytes": 8192, "core_batch": 1}

        def family(host, **changes):
            backend = {"verified_traffic": {"operations": 12000, "payload_bytes": 8192}, "cleanup_errors": [],
                       "circuit": {"source": f"{host}:1234", "destination": f"{host}:5678"}}
            return {"status": "passed", "trials": [{"backends": {"rust": backend | changes}}]}

        families = {"ipv4": family("127.0.0.1"), "ipv6": family("[::1]")}
        report = {"schema": 1, "profile": name, "status": "passed", "check_only": True, "inputs_verified": True,
                  "settings": settings, "deployment": {"rust": {}}, "families": families}
        with (TemporaryDirectory() as scratch, patch("run_suite.record_host"),
              patch("run_suite.run_job", return_value=True) as run_job):
            args.output = Path(scratch)
            path = args.output / name / "result.json"
            path.parent.mkdir()

            def accepted(**override):
                path.write_text(json.dumps(report | override), encoding="utf-8")
                return run_and_summarize(args)

            self.assertFalse(accepted())
            summary = (args.output / "summary.md").read_text(encoding="utf-8")
            self.assertIn("peer-tcp-throughput: No result file", summary)
            self.assertIn("uncorked throughput check passed", summary)
            args.job["reports"] = name
            with patch("run_suite.selected_cases", return_value=[("tcp", UNCORKED["tcp"])]):
                self.assertTrue(accepted())
                self.assertFalse(accepted(settings=settings | {"window": 1}))
                self.assertFalse(accepted(deployment={"rust": {}, "c": {}}))
                self.assertFalse(accepted(families={"ipv4": families["ipv4"]}))
                short = family("[::1]", verified_traffic={"operations": 11999, "payload_bytes": 8192})
                self.assertFalse(accepted(families=families | {"ipv6": short}))
                run_job.return_value = False
                self.assertFalse(accepted())

    def test_failed_suite_still_checks_primary_metrics_and_lists_missing_cases(self):
        args = arguments("ecc", "cli")
        with TemporaryDirectory() as scratch:
            args.output = Path(scratch)
            first = args.output / "ecc-1"
            first.mkdir()
            (first / "result.json").write_text(
                '{"schema":1,"status":"passed","inputs_verified":true,"comparison":'
                '{"p95_ns":{"c_median":1000,"rust_median":2000,"median_rust_over_c":2}}}',
                encoding="utf-8")
            with patch("run_suite.run_job", return_value=False):
                self.assertFalse(run_and_summarize(args))
            report = (args.output / "summary.md").read_text(encoding="utf-8")
        self.assertIn("Unknown measurement host", report)
        self.assertIn("ecc-1024: No result file", report)


if __name__ == "__main__":
    unittest.main()
