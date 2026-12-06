"""Verify that selected command builds and cases can fail independently."""

from argparse import Namespace
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase, mock

from cli_cases import compare


class CommandCases(TestCase):
    def compare(self, selection, failure=None):
        calls = []

        def run(argv, *, check):
            options = dict(zip(argv[3::2], argv[4::2], strict=True))
            name = options["--output"].name
            calls.append((name, options))
            return CompletedProcess(argv, int(name == failure))

        args = Namespace(workload=selection, reference=Path("reference.json"),
                         hyperfine=Path("hyperfine"), output=Path("results"))
        with mock.patch("cli_cases.subprocess.run", side_effect=run), mock.patch("builtins.print"):
            status = compare(args)
        return status, calls

    def test_failed_base32_case_does_not_stop_the_other_profiles(self):
        status, calls = self.compare("all", "base32-encode-64")
        self.assertEqual(status, 1)
        self.assertEqual([name for name, _ in calls], [
            "base32.json", "base32-encode-64", "base32-decode-64", "base32-encode-1048577",
            "base32-decode-1048577", "ecc.json", "ecc-1", "ecc-1024",
        ])
        for name, options in calls[1:5]:
            self.assertEqual(name, f"base32-{options['--mode']}-{options['--bytes']}")
            self.assertEqual(options["--rust-tool-build"], Path("results/build/base32.json"))

    def test_failed_build_skips_its_cases_only(self):
        status, calls = self.compare("all", "base32.json")
        self.assertEqual(status, 1)
        self.assertEqual([name for name, _ in calls], ["base32.json", "ecc.json", "ecc-1", "ecc-1024"])

    def test_ecc_reuses_one_receipt_for_both_batch_sizes(self):
        status, calls = self.compare("ecc")
        self.assertEqual(status, 0)
        self.assertEqual([name for name, _ in calls], ["ecc.json", "ecc-1", "ecc-1024"])
        self.assertEqual(calls[0][1]["--app"], "gnunet-ecc")
        for name, options in calls[1:]:
            self.assertEqual(name, f"ecc-{options['--keys']}")
            self.assertEqual(options["--rust-tool-build"], Path("results/build/ecc.json"))
