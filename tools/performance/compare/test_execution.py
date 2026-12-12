"""Exercise report completion without starting benchmark actors."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from execution import UpstreamBlocked, recording


class RecordingTests(unittest.TestCase):
    def record(self, *, bind_inputs=True, complete=None, workload_error=None, input_error=None,
               stderr=None, on_success=None):
        inputs = Mock()
        inputs.verify.side_effect = input_error

        def finish():
            inputs.verify.assert_called_once_with()
            on_success()

        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "test-result"
            # Completion claims must come from this run.
            report = {"status": "passed", "inputs_verified": True}
            with (patch("execution.Inputs.load", return_value=inputs), redirect_stdout(StringIO()),
                  redirect_stderr(stderr if stderr is not None else StringIO()),
                  recording(output, report, complete=complete, on_success=finish if on_success is not None else None) as bind):
                if bind_inputs:
                    bind(Path("reference"), "sample")
                if workload_error is not None:
                    raise workload_error
            stored = json.loads((output / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(stored, report)
        if bind_inputs:
            inputs.verify.assert_called_once_with()
        else:
            inputs.verify.assert_not_called()
        return stored

    def test_missing_inputs_cannot_pass(self):
        report = self.record(bind_inputs=False)
        self.assertEqual(report["status"], "failed")
        self.assertNotIn("inputs_verified", report)
        self.assertEqual(report["input_failure"], "Benchmark inputs were not bound")

    def test_incomplete_workload_can_retain_verified_inputs(self):
        report = self.record(complete=lambda: False)
        self.assertEqual(report, {"status": "failed", "inputs_verified": True})

    def test_verified_complete_workload_passes(self):
        report = self.record()
        self.assertEqual(report, {"status": "passed", "inputs_verified": True})

    def test_blocked_workload_never_passes_and_cannot_hide_changed_inputs(self):
        error = UpstreamBlocked("known-exit")
        report = self.record(workload_error=error)
        self.assertEqual(report, {"status": "blocked", "inputs_verified": True, "blocker": "known-exit"})
        report = self.record(workload_error=error, input_error=ValueError("changed"))
        self.assertEqual(report, {"status": "failed", "input_failure": "ValueError: changed"})

    def test_reports_workload_and_input_errors_independently(self):
        errors = StringIO()
        report = self.record(workload_error=TimeoutError("listener did not start"),
                             input_error=ValueError("artifact digest changed"), stderr=errors)
        self.assertEqual(report, {"status": "failed", "failure": "TimeoutError: listener did not start",
                                  "input_failure": "ValueError: artifact digest changed"})
        self.assertIn("test-result: TimeoutError: listener did not start", errors.getvalue())
        self.assertIn("test-result: input verification: ValueError: artifact digest changed", errors.getvalue())

    def test_completed_workload_does_not_pass_if_inputs_changed(self):
        report = self.record(input_error=ValueError("artifact digest changed"))
        self.assertEqual(report, {"status": "failed", "input_failure": "ValueError: artifact digest changed"})

    def test_success_hook_runs_only_for_a_verified_complete_workload(self):
        finish = Mock()
        self.record(on_success=finish, input_error=ValueError("artifact digest changed"))
        self.record(on_success=finish, workload_error=ValueError("stdout mismatch"))
        finish.assert_not_called()
        self.record(on_success=finish)
        finish.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
