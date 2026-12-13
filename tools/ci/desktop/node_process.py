"""Private directories and foreground process lifetime for native node tools."""

import os
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory


WINDOWS = os.name == "nt"
PROCESS_FLAGS = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
STOP_SIGNAL = signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM


def node_directory():
    parent = None if WINDOWS else ("/private/tmp" if sys.platform == "darwin" else "/tmp")
    return TemporaryDirectory(prefix="gn-node-", dir=parent)


def private_directories(state, ipc):
    for directory in (state, ipc):
        directory.mkdir(mode=0o700)
    if WINDOWS:
        # Use the actual token SID: OWNER RIGHTS is not a qualified file owner.
        env = {**os.environ, "GNUNET_PROBE_STATE": str(state), "GNUNET_PROBE_IPC": str(ipc)}
        subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", """
                $ErrorActionPreference = 'Stop'
                $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
                foreach ($path in $env:GNUNET_PROBE_STATE, $env:GNUNET_PROBE_IPC) {
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($user)
                    $acl.SetAccessRuleProtection($true, $false)
                    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                        $user, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
                    $acl.AddAccessRule($rule)
                    Set-Acl -LiteralPath $path -AclObject $acl
                }
            """],
            env=env, stdin=subprocess.DEVNULL, check=True, timeout=15,
        )


def stop_foreground(process):
    if process.poll() is not None:
        return
    try:
        process.send_signal(STOP_SIGNAL)
        process.wait(timeout=20)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
