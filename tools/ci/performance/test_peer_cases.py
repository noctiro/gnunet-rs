from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from peer_cases import TRANSPORTS, Mode, cases, compare


class PeerCases(unittest.TestCase):
    def run_cases(self, workload, *, valgrind=None, failures=()):
        observed = []

        def run(argv, *, check):
            self.assertFalse(check)
            argv = list(map(str, argv))
            observed.append(argv)
            return CompletedProcess(argv, int(len(observed) in failures))

        with (TemporaryDirectory() as scratch, patch("commands.subprocess.run", side_effect=run),
              redirect_stdout(StringIO())):
            args = Namespace(workload=workload, valgrind=valgrind, reference=Path("ref.json"),
                             rust_node_build=Path("node.json"), rust_hello_build=Path("hello.json"),
                             output=Path(scratch) / "out")
            code = compare(args)
        return code, observed

    def test_both_transports_use_identical_paced_offers_in_separate_private_networks(self):
        rates = (500, 2_000, 8_000)
        parameters = []
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                code, [build, *calls] = self.run_cases(f"{transport}-paced")
                self.assertEqual(code, 0)
                self.assertEqual(build[2], f"peer_{transport}")
                self.assertEqual(build[-2:], ["--transport", transport])
                driver = str(Path(build[build.index("--output") + 1]) / "build-result.json")
                cases = []
                for rate, argv in zip(rates, calls, strict=True):
                    options = dict(zip(argv[6::2], argv[7::2], strict=True))
                    self.assertEqual(argv[2], f"peer_{transport}")
                    self.assertEqual(options["--family"], "both")
                    self.assertEqual(options["--transport"], transport)
                    self.assertEqual(options["--c-driver-build"], driver)
                    self.assertEqual(Path(options["--output"]).name, f"peer-{transport}-paced-{rate}")
                    self.assertEqual((int(options["--operations"]), int(options["--offer-rate"])), (8 * rate, rate))
                    self.assertEqual(options["--ack-deadline-ms"], "25")
                    self.assertEqual(options["--timeout"], "150")
                    self.assertEqual(options["--drain-timeout-ms"], "10000")
                    cases.append({key: value for key, value in options.items()
                                  if key not in ("--transport", "--output", "--c-driver-build")})
                parameters.append(cases)
        self.assertEqual(*parameters)

    def test_a_failed_case_preserves_both_transports_and_their_shared_actors(self):
        code, [build, *calls] = self.run_cases("all", valgrind=Path("vg"), failures=(2,))
        self.assertEqual(code, 1)
        self.assertEqual(Path(build[5]).name, "build_core_traffic.py")
        driver = f"{build[build.index('--output') + 1]}/build-result.json"
        expected = [(transport, case) for transport in TRANSPORTS for case in cases("all", transport)]
        for argv, (transport, case) in zip(calls, expected, strict=True):
            if case.mode is Mode.UNCORKED:
                self.assertEqual(argv[-1], "--check-rust-uncorked")
                argv = argv[:-1]
            options = dict(zip(argv[6::2], argv[7::2], strict=True))
            self.assertEqual(argv[2], f"peer_{transport}")
            self.assertEqual(options["--family"], "both")
            self.assertEqual(Path(options["--output"]).name, case.report(transport))
            self.assertEqual(options["--reference"], "ref.json")
            self.assertEqual(options["--c-driver-build"], driver)
            self.assertEqual(options["--rust-node-build"], "node.json")
            self.assertEqual(options["--rust-hello-build"], "hello.json")
            self.assertEqual(options["--cork"], "off" if case.name in ("latency", "rust-uncorked") else "bounded")
            self.assertEqual(options.get("--valgrind"), "vg" if case.mode is Mode.HEAP else None)
            if case.mode is Mode.HEAP:
                self.assertEqual(options["--timeout"], "300")

    def test_mixed_selects_one_native_case_per_transport(self):
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                code, [_, argv] = self.run_cases(f"{transport}-mixed")
                self.assertEqual(code, 0)
                self.assertEqual(argv[2], f"peer_{transport}")
                options = dict(zip(argv[6::2], argv[7::2], strict=True))
                self.assertEqual(Path(options["--output"]).name, f"peer-{transport}-mixed")
                self.assertEqual(options["--family"], "both")
                self.assertEqual(options["--pairing"], "mixed")
                self.assertEqual(options["--trials"], "2")
                self.assertEqual(options["--timeout"], "300" if transport == "udp" else "150")
                self.assertNotIn("--valgrind", options)
                self.assertNotIn("--offer-rate", options)

    def test_full_uncorked_gate_uses_the_throughput_budget_and_fails_the_suite(self):
        for transport, payload, window, count in (("tcp", 8192, 16, 12000), ("udp", 512, 8, 6000)):
            code, [_, _, measured, check] = self.run_cases(f"{transport}-peers", failures=(4,))
            self.assertEqual(code, 1)
            self.assertEqual(check[-1], "--check-rust-uncorked")
            for flag, expected in (("--payload-bytes", payload), ("--window", window), ("--operations", count)):
                self.assertEqual(check[check.index(flag) + 1], str(expected))
            for flag in ("--timeout", "--family", "--c-driver-build", "--rust-node-build", "--rust-hello-build"):
                self.assertEqual(check[check.index(flag) + 1], measured[measured.index(flag) + 1])

    def test_driver_failure_stops_all_dependent_cases(self):
        code, [build] = self.run_cases("all", failures=(1,))
        self.assertEqual(code, 1)
        self.assertEqual(Path(build[5]).name, "build_core_traffic.py")

    def test_missing_valgrind_does_not_build_an_unused_driver(self):
        self.assertEqual(self.run_cases("peer-allocations"), (1, []))
