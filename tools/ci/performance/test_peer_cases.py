from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from peer_cases import TRANSPORTS, cases, compare


class PeerCases(unittest.TestCase):
    def run_cases(self, workload, transport, *, valgrind=None, failures=()):
        args = Namespace(workload=workload, transport=transport, valgrind=valgrind, reference=Path("ref.json"),
                         rust_node_build=Path("node.json"), rust_hello_build=Path("hello.json"), output=Path("out"))
        observed = []

        def run(argv, *, check):
            self.assertFalse(check)
            argv = list(map(str, argv))
            observed.append(argv)
            return CompletedProcess(argv, int(len(observed) in failures))

        with patch("peer_cases.subprocess.run", side_effect=run), redirect_stdout(StringIO()):
            code = compare(args)
        return code, observed

    def test_both_transports_use_identical_paced_offers_in_separate_private_networks(self):
        rates = (500, 2_000, 8_000)
        parameters = []
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                code, calls = self.run_cases(f"{transport}-paced", transport)
                self.assertEqual(code, 0)
                cases = []
                for rate, argv in zip(rates, calls, strict=True):
                    options = dict(zip(argv[6::2], argv[7::2], strict=True))
                    self.assertEqual(argv[2], f"peer_{transport}")
                    self.assertEqual(options["--family"], "both")
                    self.assertEqual(options["--transport"], transport)
                    self.assertEqual(options["--output"], f"out/peer-{transport}-paced-{rate}")
                    self.assertEqual((int(options["--operations"]), int(options["--offer-rate"])), (8 * rate, rate))
                    self.assertGreater(int(options["--ack-deadline-ms"]), 0)
                    cases.append({key: value for key, value in options.items()
                                  if key not in ("--transport", "--output")})
                parameters.append(cases)
        self.assertEqual(*parameters)

    def test_a_failed_case_does_not_suppress_the_other_planned_reports(self):
        code, calls = self.run_cases("all", "tcp", valgrind=Path("vg"), failures=(1,))
        self.assertEqual(code, 1)
        expected = [case.report("tcp") for case in cases("all", "tcp")]
        self.assertEqual([Path(argv[argv.index("--output") + 1]).name for argv in calls], expected)
        self.assertTrue(all("--valgrind" not in argv for argv in calls[:-1]))
        self.assertEqual(calls[-1][-2:], ["--valgrind", "vg"])

    def test_mixed_selects_one_native_case_per_transport(self):
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                code, [argv] = self.run_cases(f"{transport}-mixed", transport)
                self.assertEqual(code, 0)
                self.assertEqual(argv[2], f"peer_{transport}")
                options = dict(zip(argv[6::2], argv[7::2], strict=True))
                self.assertEqual(options["--output"], f"out/peer-{transport}-mixed")
                self.assertEqual(options["--family"], "both")
                self.assertEqual(options["--pairing"], "mixed")
                self.assertEqual(options["--trials"], "2")
                self.assertNotIn("--valgrind", options)
                self.assertNotIn("--offer-rate", options)
