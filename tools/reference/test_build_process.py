"""Check that a timed-out build stops its child processes as well as the driver."""

import os
import select
import subprocess
import sys
import unittest

from reference.build_process import run_build_command


@unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
class BuildProcess(unittest.TestCase):
    def test_timeout_closes_the_log_held_by_the_compiler(self):
        program = """
import subprocess
import sys

child = subprocess.Popen([sys.executable, "-c", "import time; print('compiler started', flush=True); time.sleep(15)"])
child.wait()
"""
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as reader:
            with os.fdopen(write_fd, "wb") as log, self.assertRaises(subprocess.TimeoutExpired):
                run_build_command([sys.executable, "-c", program], stdout=log, timeout=2)
            self.assertTrue(select.select([reader], [], [], 2)[0])
            self.assertEqual(reader.readline(), b"compiler started\n")
            self.assertTrue(select.select([reader], [], [], 2)[0], "compiler retained the log after timeout")
            self.assertEqual(reader.read(1), b"")
