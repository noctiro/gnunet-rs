"""Exercise the tracer's ownership and a real short-lived Linux exec."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from build_reference import sha256
from linux_exec_trace import EXEC, EXIT, FORK, TRACEME, WAIT_ALL, exec_caller, launch, observe


LINUX_STOPS = unittest.skipUnless(sys.platform == "linux", "Linux kernel exec and exit stops required")


def stop(delivery, event=0):
    return (event << 16) | (delivery << 8) | 0x7f


class Trace(unittest.TestCase):
    def test_one_shot_retains_entry_arguments_and_original_exit_status(self):
        caller, path = 3, Path("/gnunet-gns")
        images = Mock()
        executed = {"argv": [str(path), "-c", "peer.conf"]}
        images.capture_stopped.side_effect = [executed, {}]
        wait = Mock(side_effect=[(caller, stop(signal.SIGTRAP, EXEC)),
                                 (caller, stop(signal.SIGTRAP, EXIT)), (caller, 3 << 8)])
        self.assertEqual(observe(Mock(), images, caller, path, None, wait), {
            "pid": caller, "program": str(path), "exit_code": 3,
            "images": {"executed": executed, "exiting": {}},
        })
        self.assertEqual(images.capture_stopped.call_args_list,
                         [call(caller, path, with_argv=True), call(caller, path, with_argv=False)])

    def test_one_shot_rejects_a_child(self):
        wait = Mock(side_effect=[(3, stop(signal.SIGTRAP, EXEC)),
                                 (3, stop(signal.SIGTRAP, FORK))])
        with self.assertRaisesRegex(ValueError, "expected exactly one fork"):
            observe(Mock(), Mock(), 3, Path("/gnunet-gns"), None, wait)

    def test_automatic_child_stop_on_either_side_of_fork_event(self):
        root, child = 3, 4
        for early in (False, True):
            with self.subTest(early_stop=early):
                api = Mock()
                api.message.return_value = child
                api.term_sender.return_value = root
                images = Mock()
                begin = [(root, stop(signal.SIGTRAP, FORK)), (child, stop(signal.SIGSTOP))]
                wait = Mock(side_effect=[
                    (root, stop(signal.SIGTRAP, EXEC)),
                    *(reversed(begin) if early else begin),
                    (child, stop(signal.SIGTRAP, EXEC)),
                    (child, stop(signal.SIGTERM)),
                    (child, stop(signal.SIGTRAP, EXIT)),
                    (child, signal.SIGTERM),
                    (root, stop(signal.SIGTRAP, EXIT)),
                    (root, 0),
                ])
                result = observe(api, images, root, Path("/caller"), Path("/helper"), wait)
                self.assertEqual(result["sigterm"], [{"pid": child, "sender_pid": root}])
                self.assertEqual(result["helper"]["exit_code"], -signal.SIGTERM)
                self.assertEqual(result["caller"]["exit_code"], 0)
                self.assertEqual(set(result["caller"]["images"]), {"executed", "launching_helper", "exiting"})
                self.assertEqual(set(result["helper"]["images"]), {"executed", "exiting"})
                api.resume.assert_any_call(child, signal.SIGTERM)
                wait.assert_called_with(-1, WAIT_ALL)

    def test_extra_process_outside_the_expected_tree_is_refused(self):
        api = Mock()
        api.message.return_value = 4
        wait = Mock(side_effect=[(3, stop(signal.SIGTRAP, EXEC)),
                                 (3, stop(signal.SIGTRAP, FORK)),
                                 (5, stop(signal.SIGSTOP))])
        with self.assertRaisesRegex(ValueError, "unexpected tracee stop"):
            observe(api, Mock(), 3, Path("/caller"), Path("/helper"), wait)

    def test_interrupted_initial_wait_kills_and_reaps_owned_child(self):
        api = Mock()
        # Python 3.11 on macOS exposes the wait flags without os.waitid.
        with (patch("linux_exec_trace.os.fork", return_value=42),
              patch("linux_exec_trace.os.waitpid", side_effect=[KeyboardInterrupt, (42, signal.SIGKILL)]) as wait,
              patch("linux_exec_trace.os.waitid", create=True, return_value=SimpleNamespace(si_code=os.CLD_TRAPPED)),
              patch("linux_exec_trace.os.kill") as kill):
            with self.assertRaises(KeyboardInterrupt):
                launch(api, Mock(), ["/caller"], Path("/helper"))
        kill.assert_called_once_with(42, signal.SIGKILL)
        self.assertEqual(wait.call_count, 2)
        api.follow.assert_not_called()

    def test_setup_rejection_retires_a_pending_trace_exit_stop(self):
        api = Mock()
        api.follow.side_effect = PermissionError("trace setup rejected")
        with (patch("linux_exec_trace.os.fork", return_value=42),
              patch("linux_exec_trace.os.waitpid", side_effect=[(42, stop(signal.SIGSTOP)),
                    (42, stop(signal.SIGTRAP, EXIT)), (42, signal.SIGKILL)]),
              patch("linux_exec_trace.os.waitid", create=True, return_value=None),
              patch("linux_exec_trace.os.kill") as kill):
            with self.assertRaisesRegex(PermissionError, "trace setup rejected"):
                launch(api, Mock(), ["/caller"], Path("/helper"))
        kill.assert_called_once_with(42, signal.SIGKILL)
        api.resume.assert_called_once_with(42, signal.SIGKILL)

    def test_reaped_caller_is_not_signalled(self):
        with (patch("linux_exec_trace.os.fork", return_value=42),
              patch("linux_exec_trace.os.waitpid", return_value=(42, 126 << 8)) as wait,
              patch("linux_exec_trace.os.waitid", create=True, side_effect=ChildProcessError),
              patch("linux_exec_trace.os.kill") as kill):
            with self.assertRaisesRegex(ValueError, "initial trace stop"):
                launch(Mock(), Mock(), ["/caller"], Path("/helper"))
        kill.assert_not_called()
        wait.assert_called_once_with(42, 0)

    def test_child_prepares_parent_death_and_default_signals_before_exec(self):
        calls = Mock()
        with (patch("linux_exec_trace.os.getpid", return_value=42),
              patch("linux_exec_trace.os.kill", calls.kill),
              patch("linux_exec_trace.signal.signal", calls.signal),
              patch("linux_exec_trace.os.execve", calls.execve),
              patch("linux_exec_trace.os._exit", side_effect=SystemExit)):
            with self.assertRaises(SystemExit):
                exec_caller(calls.api, 7, ["/caller"])
        restored = [getattr(signal, name) for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ") if hasattr(signal, name)]
        self.assertEqual(calls.mock_calls, [call.api.follow_parent_death(7), call.api.call(TRACEME),
                         call.kill(42, signal.SIGSTOP), *(call.signal(s, signal.SIG_DFL) for s in restored),
                         call.execve("/caller", ["/caller"], os.environ)])

    @LINUX_STOPS
    def test_real_child_is_reaped_when_follow_setup_is_interrupted(self):
        code = """import os, sys
from pathlib import Path
from linux_exec_trace import Ptrace, launch

class InterruptedSetup(Ptrace):
    def follow(self, pid):
        raise InterruptedError("injected setup failure")

try:
    launch(InterruptedSetup(), None, [sys.executable], Path(sys.executable))
except InterruptedError:
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        sys.exit(0)
    raise AssertionError("initial child was not reaped")
raise AssertionError("follow setup did not run")
"""
        result = subprocess.run([sys.executable, "-B", "-c", code], cwd=Path(__file__).resolve().parent,
                                capture_output=True, timeout=10, start_new_session=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    @LINUX_STOPS
    def test_real_exec_images_and_original_signal_delivery(self):
        # The pipe makes cat live until its caller sends SIGTERM. Neither actor
        # cooperates with the tracer or emits its own image identity.
        helper = Path(shutil.which("cat") or "/usr/bin/cat").resolve(strict=True)
        caller = Path(sys.executable).resolve(strict=True)
        tracer = Path(__file__).with_name("linux_exec_trace.py")
        code = """import subprocess, sys
with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
    p.stdin.write(b'x')
    p.stdin.flush()
    assert p.stdout.read(1) == b'x'
    p.terminate()
    assert p.wait() == -15
"""
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "trace"
            result = subprocess.run([caller, "-B", tracer, "--output", output, "--helper", helper,
                                     "--", caller, "-c", code, helper],
                                    capture_output=True, timeout=15, start_new_session=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            report = json.loads((output / "processes.json").read_bytes())
            for role, phase, program in (("caller", "launching_helper", caller),
                                         ("helper", "executed", helper), ("helper", "exiting", helper)):
                binary = report[role]["images"][phase]["binary"]
                self.assertEqual(sha256(output / binary["path"]), sha256(program))
                self.assertEqual(binary["sha256"], sha256(program))
            self.assertEqual(report["helper"]["exit_code"], -signal.SIGTERM)
            self.assertEqual(report["sigterm"], [{"pid": report["helper"]["pid"],
                                                  "sender_pid": report["caller"]["pid"]}])
            self.assertEqual(report["caller"]["images"]["executed"]["argv"],
                             [str(caller), "-c", code, str(helper)])
            self.assertEqual(report["helper"]["images"]["executed"]["argv"], [str(helper)])


if __name__ == "__main__":
    unittest.main()
