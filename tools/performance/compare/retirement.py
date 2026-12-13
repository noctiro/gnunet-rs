"""Retire measured deployments without crediting a crashed reference service."""
from itertools import pairwise
import os
import re
import socket
import time

from daemon_compare.peerstore_contract import MONITOR_BLOCKER, MONITOR_EXIT, affected_c_source
from daemon_compare.processes import Harness
from daemon_compare.unix_credentials import peer_credentials
from ipc_workload import connect
from peerstore_ipc import monitor_empty

MAX_DHAT_DIAGNOSTIC = 64 * 1024


class PerformanceHarness(Harness):
    """Keep support-service monitors connected until their server retires them."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.monitors = {}

    def __exit__(self, *exc):
        try:
            super().__exit__(*exc)
        finally:
            for stream in self.monitors.values():
                stream.close()

    def ready_peerstore(self, owner, path):
        name = owner["row"]["name"]
        process = owner["process"]

        def check_alive():
            if process.poll() is not None:
                raise ValueError(f"{name} exited before PEERSTORE monitor readiness")

        deadline = time.monotonic() + 10
        stream = self.monitors[process] = connect(path, deadline, before_retry=check_alive)
        pid, uid, _ = peer_credentials(stream)
        self.check(name + "-owns-listener", pid == process.pid and uid == os.geteuid(), {"pid": pid, "uid": uid})
        monitor_empty(stream, deadline)
        check_alive()
        self.check(name + "-monitor-synced", True)

    def finish(self, owned, *args, **kwargs):
        process = owned["process"]
        stream = self.monitors.get(process)
        if stream is not None:
            name = owned["row"]["name"]
            self.check(name + "-alive-before-stop", process.poll() is None)
            timeout = stream.gettimeout()
            try:
                stream.setblocking(False)
                data = stream.recv(1, socket.MSG_PEEK)
            except BlockingIOError:
                data = None
            finally:
                stream.settimeout(timeout)
            self.check(name + "-monitor-open-before-stop", data is None,
                       None if data is None else "unexpected data" if data else "early EOF")
        code = super().finish(owned, *args, **kwargs)
        if stream is not None:
            with self.monitors.pop(process):
                self.check(owned["row"]["name"] + "-monitor-eof", stream.recv(1) == b"")
        return code


def monitor_exit_evidence(owner):
    stderr = owner["err_path"]
    if "--tool=dhat" not in owner["row"]["argv"]:
        return stderr.stat().st_size == 0
    with stderr.open("rb") as stream:
        log = stream.read(MAX_DHAT_DIAGNOSTIC + 1)
    if len(log) > MAX_DHAT_DIAGNOSTIC or not all(re.match(rb"==\d+==", line) for line in log.splitlines()):
        return False
    frame = re.search(rb"==\d+==\s+at 0x[0-9a-fA-F]+: (\w+)", log)
    return frame is not None and frame[1] == b"client_disconnect_cb"


class Retirement:
    def __init__(self, harness, reference, peerstores):
        self.harness = harness
        self.blocked = []
        self.monitored = []
        if not peerstores:
            return
        source = {"reference_build_kind": reference.receipt["kind"], "upstream": reference.upstream}
        if not affected_c_source(source):
            return
        executable = str(reference.executables["peerstore"])
        for owner in peerstores:
            name = owner["row"]["name"]
            harness.check(name + "-reference-peerstore", (executable, "-c") in pairwise(owner["row"]["argv"]))
            harness.check(name + "-alive-before-retirement", owner["process"].poll() is None)
            self.monitored.append(owner)

    def finish(self, owner, *, expected=0, timeout=10):
        if not any(owner is monitored for monitored in self.monitored):
            self.harness.finish(owner, expected=expected, require_stop=True, timeout=timeout)
            return
        actor = owner["row"]
        name = actor["name"]
        code = self.harness.finish(owner, expected=None, timeout=timeout)
        if code == MONITOR_EXIT and not actor.get("forced_kill") and not actor.get("forced_cleanup"):
            self.harness.check(name + "-monitor-exit-evidence", monitor_exit_evidence(owner))
            actor["blocker"] = MONITOR_BLOCKER
            self.blocked.append(name)
            return
        self.harness.check(name + "-graceful-exit", code == expected and not actor.get("forced_kill"),
                           {"actual": code, "expected": expected})
        self.harness.check(name + "-stopped-on-request", actor.get("stop_signal") == "SIGTERM")
