"""Wait for a POSIX build command and stop its whole process group on interruption."""

import os
import signal
import subprocess


def run_build_command(argv, *, stdout, timeout, cwd=None, env=None):
    with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                          stderr=subprocess.STDOUT, start_new_session=True) as child:
        try:
            return child.wait(timeout=timeout)
        except BaseException:
            # Meson and Make can have compilers running after the driver is killed.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
