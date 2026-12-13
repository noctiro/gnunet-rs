"""Check that a failed measurement does not suppress independent comparisons."""

from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dht_cases import compare as compare_dht
from matrix import matrix
from peer_cases import UNCORKED
from run_suite import run_and_summarize, run_job


LINUX = {"system": "Linux", "machine": "x86_64", "name": "linux", "runner": "linux",
         "target": "x86_64-unknown-linux-gnu"}


def arguments(workload, suite, *, hyperfine="/test/hyperfine"):
    [job] = [job for job in matrix(workload, {"include": [LINUX]})["include"] if job["suite"] == suite]
    return SimpleNamespace(job=job, workload=workload, output=Path("out"), reference=Path("c-build.json"),
                           hyperfine=hyperfine, valgrind=None, jobs="2")


class SuiteExecution(unittest.TestCase):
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
