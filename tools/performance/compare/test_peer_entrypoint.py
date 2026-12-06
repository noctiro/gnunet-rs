"""Check that the standalone peer benchmark loads without a checkout cwd."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class PeerEntrypoint(unittest.TestCase):
    def test_help_loads_runner_and_workload_from_another_directory(self):
        runner = Path(__file__).resolve().with_name("peer.py")
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run([sys.executable, "-B", "-E", runner, "--help"],
                                       cwd=directory, text=True, capture_output=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--family {4,6,both}", completed.stdout)
        self.assertIn("--transport {tcp,udp,quic}", completed.stdout)
        self.assertIn("--rust-node-build", completed.stdout)


if __name__ == "__main__":
    unittest.main()
