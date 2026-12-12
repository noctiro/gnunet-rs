"""Retire measured deployments without crediting a crashed reference service."""
from itertools import pairwise
import re

from daemon_compare.peerstore_contract import MONITOR_BLOCKER, MONITOR_EXIT, affected_c_source

MAX_DHAT_DIAGNOSTIC = 64 * 1024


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
