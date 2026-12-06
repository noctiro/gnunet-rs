"""Check FS profile selection and isolate failed tools, builds and cases."""

from argparse import Namespace
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase, mock

import fs_cases


DOWNLOAD_ACTORS = {"fs-datastore.json", "fs-download.json", "fs-pils.json", "fs-service.json"}
DOWNLOAD_CASES = {"fs-download-1024", "fs-download-4194305"}


class FsCases(TestCase):
    def run_cases(self, workload, *, hyperfine=Path("hyperfine"), valgrind=None, heap=False, failures=()):
        calls = {}

        def run(argv, *, check):
            self.assertFalse(check)
            options = argv[3:]
            output = options[options.index("--output") + 1].name
            self.assertNotIn(output, calls)
            calls[output] = (argv[2].name, options)
            return CompletedProcess(argv, int(output in failures))

        args = Namespace(workload=workload, output=Path("out"), reference=Path("ref.json"),
                         hyperfine=hyperfine, valgrind=valgrind, heap=heap)
        with mock.patch.object(fs_cases.subprocess, "run", side_effect=run), mock.patch("builtins.print"):
            status = fs_cases.compare(args)
        return status, calls

    def test_each_workload_builds_only_its_own_actors(self):
        for workload, artifacts in (
            ("fs-scan", {"fs-scan.json", "fs-scan-1", "fs-scan-2048"}),
            ("fs-content", {"fs-publish.json", "fs-content-1024", "fs-content-4194305"}),
            ("fs-publish", {"fs-publish.json", "fs-datastore.json", "fs-publish-1024", "fs-publish-4194305"}),
            ("fs-download", DOWNLOAD_ACTORS | DOWNLOAD_CASES),
            ("fs-allocations", {"fs-scan.json", "fs-allocations"}),
        ):
            with self.subTest(workload=workload):
                status, calls = self.run_cases(workload, valgrind=Path("valgrind"))
                self.assertEqual(status, 0)
                self.assertEqual(calls.keys(), artifacts)
                self.assertEqual("--with-datastore" in fs_cases.reference_options(fs_cases.cases(workload)),
                                 "fs-datastore.json" in artifacts)

    def test_download_does_not_stage_the_scan_or_require_hyperfine(self):
        self.assertEqual(fs_cases.reference_options(fs_cases.cases("fs-download")),
                         ("--with-fs-download-benchmark", "--with-datastore"))
        self.assertEqual(set(fs_cases.reference_options(fs_cases.cases("all"))),
                         {"--with-fs-download-benchmark", "--with-datastore", "--with-fs-scan-benchmark"})
        status, calls = self.run_cases("fs-download", hyperfine=None, failures=("fs-service.json",))
        self.assertEqual(status, 1)
        self.assertEqual(calls.keys(), DOWNLOAD_ACTORS)

    def test_native_all_reuses_actors_and_reports_the_same_cases(self):
        status, calls = self.run_cases("all")
        self.assertEqual(status, 0)
        self.assertEqual(calls.keys(), {case.report for case in fs_cases.cases("all")} |
                         {"fs-scan.json", "fs-publish.json"} | DOWNLOAD_ACTORS)
        self.assertEqual(calls["fs-publish-4194305"][0], "fs_publish.py")
        _, argv = calls["fs-publish-4194305"]
        options = dict(zip(argv[::2], argv[1::2], strict=True))
        self.assertEqual(options["--bytes"], "4194305")
        self.assertEqual(options["--rust-publish-build"], Path("out/build/fs-publish.json"))
        self.assertEqual(options["--rust-datastore-build"], Path("out/build/fs-datastore.json"))
        self.assertNotIn("--hyperfine", options)

    def test_missing_hyperfine_does_not_skip_publish_or_heap(self):
        status, calls = self.run_cases("all", hyperfine=None, valgrind=Path("valgrind"), heap=True)
        self.assertEqual(status, 1)
        self.assertEqual(calls.keys(), {"fs-publish.json", "fs-datastore.json", "fs-publish-1024",
                                        "fs-publish-4194305", "fs-scan.json", "fs-allocations"}
                         | DOWNLOAD_ACTORS | DOWNLOAD_CASES)

    def test_missing_requested_valgrind_does_not_mark_native_results_as_failed(self):
        status, calls = self.run_cases("all", heap=True)
        self.assertEqual(status, 1)
        self.assertNotIn("fs-allocations", calls)
        self.assertIn("fs-scan-2048", calls)
        self.assertIn("fs-publish-4194305", calls)

    def test_failed_helper_build_and_content_case_keep_independent_cases(self):
        status, calls = self.run_cases("all", valgrind=Path("valgrind"), heap=True,
                                       failures=("fs-scan.json", "fs-content-1024"))
        self.assertEqual(status, 1)
        self.assertEqual(calls.keys(), {"fs-scan.json", "fs-publish.json", "fs-datastore.json",
                                        "fs-content-1024", "fs-content-4194305", "fs-publish-1024",
                                        "fs-publish-4194305"} | DOWNLOAD_ACTORS | DOWNLOAD_CASES)
