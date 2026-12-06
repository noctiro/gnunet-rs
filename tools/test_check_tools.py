"""Controls for discovery, failure aggregation and bounded execution."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_tools

PASSING_SUITE = """import unittest

class Example(unittest.TestCase):
    def test_addition(self):
        self.assertEqual(2 + 2, 4)
"""


class RunnerTests(unittest.TestCase):
    def test_desktop_group_keeps_full_syntax_and_requires_each_tool_family(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(check_tools, "SELF_TESTS", ()):
            root = Path(temp)
            files = {"tools/ci/desktop/test_archive.py": PASSING_SUITE,
                     "tools/rust_build/test_artifacts.py": PASSING_SUITE,
                     "tools/ci/desktop_other/test_posix.py": "raise RuntimeError()",
                     "adapters/posix/test_fork.py": "def broken(:"}
            for name, body in files.items():
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(body)
            sources, suites = check_tools.discover(root, "desktop")
            self.assertEqual(sources, check_tools.discover(root, "all")[0])
            self.assertEqual(suites, [("tools/ci/desktop/test_archive.py",), ("tools/rust_build/test_artifacts.py",)])
            output = root / "results"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check_tools.run(root, sources, suites, 5, output, "desktop"), 1)
            report = json.loads((output / "result.json").read_text())
            self.assertEqual(report["group"], "desktop")
            self.assertEqual(report["syntax"]["checked"], 4)
            self.assertTrue(all(row["exit_code"] == 0 for row in report["suites"]))
            (root / "tools/rust_build/test_artifacts.py").unlink()
            with self.assertRaisesRegex(ValueError, "no desktop tool tests discovered under tools/rust_build"):
                check_tools.discover(root, "desktop")

    def test_non_suite_syntax_failure_fails_report_with_green_suites(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tools").mkdir()
            (root / "tools/helper.py").write_text("raise RuntimeError('must not execute')")
            (root / "platform").mkdir()
            (root / "platform/sdk_checker.py").write_text("raise RuntimeError('must not execute')")
            (root / "tools/test_ok.py").write_text(PASSING_SUITE)
            with patch.object(check_tools, "SELF_TESTS", ()):
                sources, suites = check_tools.discover(root)
            output = root / "before"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check_tools.run(root, sources, suites, 5, output, "all"), 0)
            passing = json.loads((output / "result.json").read_text())
            self.assertEqual(passing["status"], "passed")
            self.assertEqual(passing["syntax"], {"checked": 3, "failures": []})
            (root / "platform/sdk_checker.py").write_text("def broken(:")
            output = root / "after"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(check_tools.run(root, sources, suites, 5, output, "all"), 1)
            result = json.loads((output / "result.json").read_text())
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["suites"][0]["exit_code"], 0)
            self.assertIn("platform/sdk_checker.py:1:", result["syntax"]["failures"][0])
            self.assertIn("platform/sdk_checker.py:1:", errors.getvalue())
            self.assertFalse((root / "platform/__pycache__").exists())

    def test_discovered_module_without_main_runs_and_empty_module_fails(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(check_tools, "SELF_TESTS", ()):
            root = Path(temp)
            for name in ("empty", "failing"):
                (root / "tools" / name).mkdir(parents=True)
            (root / "tools/empty/test_sample.py").write_text("")
            (root / "tools/failing/helper.py").write_text("MESSAGE = 'sibling helper loaded'")
            (root / "tools/failing/test_sample.py").write_text(
                """\
import unittest

import check_tools
from helper import MESSAGE

class Example(unittest.TestCase):
    def test_failure(self):
        self.fail(f"{MESSAGE}; shared tool: {check_tools.__name__}")
"""
            )
            sources, suites = check_tools.discover(root)
            output = root / "results"
            with (
                patch.dict(os.environ, PYTHONSAFEPATH="1"),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(check_tools.run(root, sources, suites, 5, output, "all"), 1)
            empty, failing = json.loads((output / "result.json").read_text())["suites"]
            self.assertNotEqual(empty["exit_code"], 0)
            self.assertNotEqual(failing["exit_code"], 0)
            self.assertIn("No unittest cases discovered", (output / empty["log"]).read_text())
            self.assertIn(
                "AssertionError: sibling helper loaded; shared tool: check_tools",
                (output / failing["log"]).read_text(),
            )

    def test_discovery_is_sorted_excludes_outputs_and_does_not_follow_links(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for path in check_tools.SELF_TESTS:
                script = root / path
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text("")
            expected = [".github/actions/example/test_contract.py", "tools/release_tests.py", "adapters/example/tools/test_tools.py",
                        "crates/example/tools/guard_tests.py", "platform/sdk/test_tools.py",
                        "tests/selftest.py"]
            generated = ["tools/target/test_hidden.py", "platform/sdk/target/test_hidden.py"]
            for path in [*expected, *generated, "tools/check_tools.py"]:
                script = root / path
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text("")
            (root / "tools/alias").symlink_to(root / "adapters", target_is_directory=True)
            sources, suites = check_tools.discover(root)
            self.assertEqual(suites, sorted(
                [(path,) for path in expected]
                + [(path, "--self-test") for path in check_tools.SELF_TESTS]
            ))
            self.assertIn("tools/check_tools.py", sources)
            self.assertFalse(set(generated) & set(sources))
            (root / "tools/test_link.py").symlink_to(root / "tools/check_tools.py")
            with self.assertRaisesRegex(ValueError, "symlink"):
                check_tools.discover(root)
            (root / "tools/test_link.py").unlink()
            (root / "apps").symlink_to(root / "tools", target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "source directory must not be a symlink"):
                check_tools.discover(root)

    def test_nonzero_and_timeout_failures_do_not_skip_remaining_suites(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "failed.py").write_text("raise SystemExit(7)")
            (root / "timeout.py").write_text("import time; time.sleep(60)")
            (root / "last.py").write_text("from pathlib import Path; Path('ran').touch()")
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                names = ["failed.py", "timeout.py", "last.py"]
                status = check_tools.run(root, names, [(name, "--self-test") for name in names], 1, root / "results", "all")
            self.assertEqual(status, 1)
            self.assertTrue((root / "ran").is_file())
            self.assertIn("exit 7", errors.getvalue())
            self.assertIn("timeout after 1s", errors.getvalue())
            self.assertIn("1/3 passed", output.getvalue())

    def test_inherited_optimization_cannot_disable_control_assertions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "assertions.py").write_text("import sys; assert sys.flags.optimize == 0")
            with patch.dict(os.environ, {"PYTHONOPTIMIZE": "1"}):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(check_tools.run(
                        root, ["assertions.py"], [("assertions.py", "--self-test")], 5, root / "results", "all"), 0)

    def test_failure_log_and_report_preserve_actual_child_exit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "failed.py").write_text("print('child diagnostic'); raise SystemExit(9)")
            output = root / "results"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(check_tools.run(root, ["failed.py"], [("failed.py", "--self-test")], 5, output, "all"), 1)
            report = json.loads((output / "result.json").read_text())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["syntax"]["failures"], [])
            result = report["suites"][0]
            self.assertEqual(result["exit_code"], 9)
            self.assertEqual(result["failure"], "exit 9")
            self.assertIn("child diagnostic", (output / result["log"]).read_text())
            self.assertIn("child diagnostic", errors.getvalue())
            with self.assertRaises(FileExistsError):
                check_tools.run(root, [], [], 5, output, "all")


if __name__ == "__main__":
    unittest.main()
