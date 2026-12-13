"""Check the disposable node's listeners, lifetime and temporary state."""

from contextlib import redirect_stdout
from io import StringIO
import signal
import unittest
from unittest.mock import patch

from ci.desktop.node_process import STOP_SIGNAL
from dev_node import serve


class DevNode(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.launch = self.enterContext(patch("dev_node.subprocess")).Popen
        self.process = self.launch.return_value

    def option(self, name):
        argv = self.launch.call_args.args[0]
        return argv[argv.index(name) + 1]

    def test_foreground_exit_preserves_status_and_removes_private_state(self):
        def wait():
            state, ipc = self.option("--state-directory"), self.option("--ipc-directory")
            self.assertTrue(state.is_dir() and ipc.is_dir())
            self.assertNotEqual(state, ipc)
            self.assertEqual(state.parent, ipc.parent)
            (state / "identity").touch()
            return 7

        self.process.wait.side_effect = wait
        self.process.poll.return_value = 7
        self.assertEqual(serve("node"), 7)
        self.process.send_signal.assert_not_called()
        for bind in ("--tcp-bind", "--udp4-bind"):
            self.assertEqual(self.option(bind), "127.0.0.1:0")
        self.assertIn("--no-dns", self.launch.call_args.args[0])
        self.assertFalse(self.option("--state-directory").parent.exists())

    def test_interrupt_stops_node_before_cleanup(self):
        def stop(signal):
            self.assertEqual(signal, STOP_SIGNAL)
            self.assertTrue(self.option("--ipc-directory").is_dir())

        self.process.send_signal.side_effect = stop
        self.process.wait.side_effect = [KeyboardInterrupt, 0]
        self.process.poll.side_effect = [None, 0]
        with self.assertRaises(KeyboardInterrupt):
            serve("node")
        self.process.send_signal.assert_called_once()
        self.assertEqual(self.process.wait.call_count, 2)
        self.assertFalse(self.option("--ipc-directory").parent.exists())

    def test_failed_launch_removes_temporary_directory(self):
        self.launch.side_effect = FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            serve("missing")
        self.assertFalse(self.option("--state-directory").parent.exists())

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "requires Unix hangup signals")
    def test_hangup_during_launch_defers_stop_until_child_is_owned(self):
        def launch(*args, **kwargs):
            signal.raise_signal(signal.SIGHUP)
            return self.process

        self.launch.side_effect = launch
        self.process.poll.side_effect = [None, 0]
        with self.assertRaises(KeyboardInterrupt):
            serve("node")
        self.process.send_signal.assert_called_once_with(STOP_SIGNAL)
        self.process.wait.assert_called_once()
        self.assertFalse(self.option("--state-directory").parent.exists())

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "requires Unix hangup signals")
    def test_repeated_interrupts_do_not_abort_shutdown(self):
        def wait(timeout=None):
            if timeout is None:
                signal.raise_signal(signal.SIGHUP)
            signal.raise_signal(signal.SIGTERM)
            signal.raise_signal(signal.SIGINT)
            self.assertTrue(self.option("--ipc-directory").is_dir())
            return 0

        previous = signal.getsignal(signal.SIGHUP)
        self.process.wait.side_effect = wait
        self.process.poll.side_effect = [None, 0]
        with self.assertRaises(KeyboardInterrupt):
            serve("node")
        self.assertEqual(signal.getsignal(signal.SIGHUP), previous)
        self.process.send_signal.assert_called_once_with(STOP_SIGNAL)
        self.process.kill.assert_not_called()
        self.assertFalse(self.option("--ipc-directory").parent.exists())


if __name__ == "__main__":
    unittest.main()
