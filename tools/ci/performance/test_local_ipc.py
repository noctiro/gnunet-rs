"""Check that the local IPC runner executes each planned case and preserves failures."""
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

import local_ipc


class LocalIpc(TestCase):
    def run_cases(self, *, native, nat=False, hyperfine=None, require_cli=False, valgrind=None, fail=None):
        calls = []

        def run(argv, *, check):
            del check
            script = Path(argv[2]).name
            args = argv[3:]
            output = args[args.index("--output") + 1]
            calls.append((script, output.name, args))
            return Namespace(returncode=int(output.name == fail))

        with (TemporaryDirectory() as scratch,
              mock.patch("commands.subprocess.run", side_effect=run), mock.patch("builtins.print")):
            args = Namespace(output=Path(scratch), reference=Path("build-result.json"),
                             native=native, nat=nat, hyperfine=hyperfine, require_cli=require_cli, valgrind=valgrind)
            status = local_ipc.compare(args)
        return status, {name: args for script, name, args in calls if script == "run.py"}, calls

    def test_same_suite_runs_mutation_and_reopen_cases_with_one_datastore_build(self):
        status, reports, calls = self.run_cases(native=True, hyperfine=Path("hyperfine"), valgrind=Path("valgrind"))
        self.assertEqual(status, 0)
        self.assertEqual(set(reports), set(local_ipc.NATIVE_REPORTS + local_ipc.HEAP_REPORTS))
        for name, size in (("datastore", "1024"), ("datastore-large", "32768"), ("datastore-reopen", "8192")):
            args = reports[name]
            self.assertEqual(args[args.index("--payload-bytes") + 1], size)
        args = reports["datastore-reopen"]
        self.assertEqual(args[args.index("--retained-records") + 1], "1024")
        self.assertNotIn("--valgrind", args)
        self.assertIn("--hyperfine", reports["statistics"])
        self.assertIn("--valgrind", reports["statistics-allocations"])
        watch, statistics = reports["statistics-watch"], reports["statistics"]
        self.assertEqual(watch[watch.index("--profile") + 1], "statistics-watch")
        self.assertNotIn("--hyperfine", watch)
        self.assertEqual(watch[watch.index("--rust-service-build") + 1],
                         statistics[statistics.index("--rust-service-build") + 1])
        self.assertEqual(sum(script == "build_actor.py" and name == "statistics.json" for script, name, _ in calls), 1)
        self.assertEqual(sum(script == "build_actor.py" and name == "datastore.json" for script, name, _ in calls), 1)

    def test_missing_required_timer_does_not_drop_daemon_results_or_clear_failure(self):
        status, reports, calls = self.run_cases(native=True, require_cli=True)
        self.assertEqual(status, 1)
        self.assertEqual(tuple(reports), local_ipc.NATIVE_REPORTS)
        self.assertTrue(all("--hyperfine" not in args for args in reports.values()))
        self.assertFalse(any(name.endswith("-cli.json") for _, name, _ in calls))

    def test_failed_client_build_leaves_other_comparisons_available(self):
        status, reports, _ = self.run_cases(native=True, hyperfine=Path("hyperfine"),
                                            require_cli=True, fail="statistics-cli.json")
        self.assertEqual(status, 1)
        self.assertEqual(set(reports), set(local_ipc.NATIVE_REPORTS))
        self.assertNotIn("--hyperfine", reports["statistics"])
        self.assertIn("--hyperfine", reports["pils"])

    def test_payload_profiles_share_one_actor_and_keep_reports_after_failure(self):
        status, reports, calls = self.run_cases(native=True, valgrind=Path("valgrind"), fail="core-local-small")
        self.assertEqual(status, 1)
        self.assertEqual(set(reports), set(local_ipc.NATIVE_REPORTS + local_ipc.HEAP_REPORTS))
        case_order = [name for _, name, _ in calls]
        for owner in ("core", "cadet"):
            with self.subTest(owner=owner):
                self.assertIn(f"--with-{owner}", local_ipc.REFERENCE_OPTIONS)
                [build] = [args for script, name, args in calls if script == "build_actor.py" and name == f"{owner}.json"]
                self.assertEqual(build[build.index("--app") + 1], f"gnunet-service-{owner}")
                for variant, size in (("small", "32"), ("large", "32768")):
                    args = reports[f"{owner}-local-{variant}"]
                    self.assertEqual(args[args.index("--profile") + 1], f"{owner}-local")
                    self.assertEqual(args[args.index("--payload-bytes") + 1], size)
                    self.assertEqual(args[args.index("--rust-service-build") + 1], build[build.index("--output") + 1])
                    self.assertNotIn("--valgrind", args)
                self.assertLess(case_order.index(f"{owner}.json"), case_order.index(f"{owner}-local-small"))
                self.assertLess(case_order.index(f"{owner}-local-small"), case_order.index(f"{owner}-local-large"))

    def test_pils_cli_and_service_are_built_for_the_native_signing_case(self):
        status, reports, calls = self.run_cases(native=True, hyperfine=Path("hyperfine"))
        self.assertEqual(status, 0)
        self.assertIn("--with-pils", local_ipc.REFERENCE_OPTIONS)
        for role, app in (("pils", "gnunet-service-pils"), ("pils-cli", "gnunet-pils")):
            [build] = [args for script, name, args in calls if script == "build_actor.py" and name == role + ".json"]
            self.assertEqual(build[build.index("--app") + 1], app)
        self.assertIn("--rust-client-build", reports["pils"])
        self.assertIn("--hyperfine", reports["pils"])

    def test_failed_daemon_build_skips_only_cases_owned_by_that_daemon(self):
        status, reports, _ = self.run_cases(native=True, valgrind=Path("valgrind"), fail="datastore.json")
        self.assertEqual(status, 1)
        self.assertEqual(set(reports), set(local_ipc.NATIVE_REPORTS + local_ipc.HEAP_REPORTS) -
                         {"datastore", "datastore-large", "datastore-reopen", "datastore-allocations"})

    def test_namecache_cases_use_one_driver(self):
        status, reports, calls = self.run_cases(native=True)
        self.assertEqual(status, 0)
        [build] = [args for script, _, args in calls if script == "build_namecache_client.py"]
        driver = build[build.index("--output") + 1] / "build-result.json"
        for name in ("namecache", "namecache-cycle"):
            args = reports[name]
            self.assertEqual(args[args.index("--c-driver-build") + 1], driver)

    def test_driver_failure_skips_only_namecache(self):
        status, reports, _ = self.run_cases(native=True, fail="namecache-driver")
        self.assertEqual(status, 1)
        self.assertEqual(set(reports), set(local_ipc.NATIVE_REPORTS) - {"namecache", "namecache-cycle"})

    def test_instrumented_only_skips_native_loads(self):
        status, reports, calls = self.run_cases(native=False, valgrind=Path("valgrind"))
        self.assertEqual(status, 0)
        self.assertEqual(tuple(reports), local_ipc.HEAP_REPORTS)
        self.assertEqual(len(calls), 4)

    def test_nat_only_compares_both_families_using_one_release_actor(self):
        status, reports, calls = self.run_cases(native=False, nat=True)
        self.assertEqual(status, 0)
        self.assertEqual(tuple(reports), ("nat-ipv4", "nat-ipv6"))
        [build] = [args for script, _, args in calls if script == "build_actor.py"]
        self.assertEqual(build[build.index("--app") + 1], "gnunet-service-nat")
        for profile, args in reports.items():
            self.assertEqual(args[args.index("--profile") + 1], profile)
            self.assertEqual(args[args.index("--rust-service-build") + 1], build[build.index("--output") + 1])


if __name__ == "__main__":
    import unittest

    unittest.main()
