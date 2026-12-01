#!/usr/bin/env python3
"""Exercise official C and Rust ARM executables in both directions on Linux."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

from build_reference import GIT_BUILD, check_reference_config, recorded_source_state
from statistics_daemons import Harness, ROOT, artifact, digest, save, signal_owned
from statistics_storage_probe import (CONFIRM, COUNTER, DISCONNECT, END, GET,
                                      PEER_CREDENTIALS, PERSISTENT, exchange,
                                      frame, header_only, names, update, value)


def source_revision():
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def socket_peer(path):
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(0.1)
        try:
            peer.connect(os.fspath(path))
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
            return None
        pid, uid, _ = PEER_CREDENTIALS.unpack(
            peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size))
    if pid <= 0 or uid != os.geteuid():
        raise ValueError(f"{path} is not served by an owned process")
    return pid


class ArmHarness(Harness):
    def cleanup_owned(self, owned):
        process = owned["process"]
        if process is not None and not owned["row"]["one_shot"] and process.returncode is None:
            # The unreaped leader reserves the group ID even if it exited before
            # we identified its child. Retire the group before Popen can reap it.
            try:
                if signal_owned(process, signal.SIGKILL):
                    owned["row"]["forced_cleanup"] = True
            except OSError as error:
                self.cleanup_error(owned, "ARM group cleanup", error)
        super().cleanup_owned(owned)


def manager_exit(process):
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


def wait_for_manager_exit(process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if (status := manager_exit(process)) is not None:
            return status
        time.sleep(0.02)
    raise TimeoutError("ARM did not exit after shutdown")


def observed_peer(path, process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if manager_exit(process) is not None:
            raise ValueError(f"ARM exited before {path.name} was ready")
        if (pid := socket_peer(path)) is not None:
            return pid
        time.sleep(0.02)
    raise TimeoutError(f"no listener at {path}")


def retired(pidfd, timeout=0):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return any(events & select.POLLIN for _, events in poll.poll(timeout * 1000))


def write_config(path, runtime, service, helper):
    states = [runtime, path, service, helper]
    if any("\n" in str(value) or "\r" in str(value) for value in states if value is not None):
        raise ValueError("ARM configuration paths must fit on one line")
    path.write_text(f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
DEFAULTCONFIG = {path}
[arm]
UNIXPATH = {runtime / 'arm.sock'}
PORT = 0
HOSTNAME = localhost
START_SYSTEM_SERVICES = NO
START_USER_SERVICES = YES
GLOBAL_PREFIX =
GLOBAL_POSTFIX =
[statistics]
TYPE = GNUNET
BINARY = {service}
CONFIG = {path}
RUN_PER_USER = YES
IMMEDIATE_START = NO
START_ON_DEMAND = NO
NOARMBIND = YES
DISABLE_SOCKET_FORWARDING = YES
UNIXPATH = {runtime / 'statistics.sock'}
DATABASE = {runtime / 'statistics.dat'}
PORT = 0
HOSTNAME = localhost
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""" + (f"[arm-rust]\nSPAWN_HELPER = {helper}\n" if helper is not None else ""), encoding="utf-8")


def case(output, report, client, manager, service, helper, reference_env, direction):
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="gn-arm-") as owned:
        runtime = Path(owned)
        arm, stats = runtime / "arm.sock", runtime / "statistics.sock"
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("GNUNET_", "XDG_", "LD_", "DYLD_", "LISTEN_"))}
        for variable in ("HOME", "GNUNET_BASE_CONFIG", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                         "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
            folder = runtime / variable.lower()
            folder.mkdir(mode=0o700)
            env[variable] = str(folder)
        env["LC_ALL"] = "C"
        c_env = {**env, **reference_env}
        client_env, server_env = (c_env, env) if direction == "C-to-Rust" else (env, c_env)
        harness = ArmHarness(output, client_env)
        report.update(commands=harness.commands, checks=harness.checks, children=[], statistics={})
        config = output / "arm.conf"
        write_config(config, runtime, service, helper)
        report["configuration"] = artifact(config, output)
        children = []

        def command(name, *options):
            return harness.command(name, [client, "-c", config, "-L", "ERROR", "-q", "-T", "5s", *options],
                                   timeout=8)

        def list_service(name, status):
            observed = command(name, "-a", "-I")
            expected = b"statistics (binary='" + os.fsencode(service) + b"', status=" + status + b")\n"
            harness.check(name + "-status", observed == expected, os.fsdecode(observed))

        def start_child(name, process):
            harness.check(name + "-silent", command(name, "-i", "statistics") == b"")
            pid = observed_peer(stats, process)
            pidfd = os.pidfd_open(pid)
            try:
                actual = os.stat(f"/proc/{pid}/exe")
                parent = next(int(line.split()[1]) for line in Path(f"/proc/{pid}/status").read_bytes().splitlines()
                              if line.startswith(b"PPid:"))
                harness.check(name + "-managed-child",
                              socket_peer(stats) == pid and parent == process.pid and not retired(pidfd),
                              {"pid": pid, "ppid": parent})
            except BaseException:
                os.close(pidfd)
                raise
            # Only a proven child may be signalled through this descriptor.
            children.append((name, pidfd))
            expected = service.stat()
            harness.check(name + "-managed-executable", (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
                          {"pid": pid, "device": actual.st_dev, "inode": actual.st_ino})
            record = {"start": name, "pid": pid, "parent": process.pid}
            report["children"].append(record)
            list_service(name + "-list", b"started")
            return pid, pidfd, record

        def query(name, pid, initialize=False):
            transcript = {"exchanges": []}
            report["statistics"][name] = transcript
            steps = [(frame(GET, names(COUNTER)), [value(COUNTER, True), header_only(END)]),
                     (frame(DISCONNECT), [header_only(CONFIRM)])]
            if initialize:
                steps.insert(0, (update(COUNTER, PERSISTENT), []))
            exchange(stats, pid, steps, transcript)

        def observe_retirement(name, pidfd, record):
            harness.check(name + "-child-retired", retired(pidfd, 10))
            harness.check(name + "-statistics-socket-removed", not os.path.lexists(stats))
            record["retired_by"] = name

        try:
            for generation in ("initial", "restarted"):
                owned_arm = harness.start(generation + "-arm", [manager, "-c", config, "-L", "ERROR"],
                                          env=server_env)
                process = owned_arm["process"]
                harness.check(generation + "-arm-listening", observed_peer(arm, process) == process.pid)
                list_service(generation + "-list", b"stopped")
                pid, pidfd, record = start_child(generation + "-start", process)
                query(generation, pid, initialize=generation == "initial")
                if generation == "initial":
                    harness.check("stop-silent", command("stop", "-k", "statistics") == b"")
                    observe_retirement("stop", pidfd, record)
                    list_service("after-stop-list", b"finished")
                    pid, pidfd, record = start_child("restart-child", process)
                    query("after-child-restart", pid)
                name = generation + "-shutdown"
                harness.check(name + "-silent", command(name, "-e") == b"")
                status = wait_for_manager_exit(process)
                harness.check(name + "-arm-exit", status.si_code == os.CLD_EXITED and status.si_status == 0,
                              {"code": status.si_code, "status": status.si_status})
                observe_retirement(name, pidfd, record)
                harness.check(name + "-arm-socket-removed", not os.path.lexists(arm))
                process.wait()
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
        finally:
            harness.cleanup()
            report["cleanup_errors"] = harness.cleanup_errors
            for name, pidfd in children:
                try:
                    if not retired(pidfd):
                        report["cleanup_errors"].append({"name": name, "error": "managed child needed forced cleanup"})
                        try:
                            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        if not retired(pidfd, 5):
                            report["cleanup_errors"].append({"name": name, "error": "managed child remains live"})
                finally:
                    os.close(pidfd)
        if report["cleanup_errors"]:
            raise RuntimeError("ARM process cleanup failed")


def run(args, report):
    raw = args.reference.read_bytes()
    receipt = json.loads(raw)
    if (receipt.get("kind") != GIT_BUILD or receipt.get("status") != "passed"
            or receipt.get("source_unchanged") is not True or "arm" not in receipt):
        raise ValueError("expected the unmodified pinned Git C build with --with-arm")
    reference = receipt["arm"]
    upstream = recorded_source_state(receipt)
    if upstream != receipt["upstream"]:
        raise ValueError("reference source changed since build")
    reference_inputs = [*reference["artifacts"].values(), *reference["libraries"],
                        *receipt["libraries"], receipt["artifacts"]["service"],
                        receipt["generated_config"], reference["generated_default_configuration"]]
    check_reference_config(Path(receipt["generated_config"]["path"]), upstream["tag"].removeprefix("v"))
    prefix = Path(receipt["prefix"])
    c_env = {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": str(prefix / "lib")}
    if receipt["runtime_environment"] != {**c_env, "DYLD_LIBRARY_PATH": str(prefix / "lib")}:
        raise ValueError("reference loader environment does not match the staged prefix")
    for row in reference_inputs:
        if digest(row["path"]) != row["sha256"]:
            raise ValueError(f"reference artifact changed: {row['path']}")

    rust_arm, rust_service, helper, rust_stats = (path.resolve(strict=True) for path in
                                                (args.rust_arm, args.rust_service, args.rust_helper, args.rust_statistics))
    c_arm, c_service = (Path(reference["artifacts"][key]["path"]) for key in ("client", "service"))
    c_stats = Path(receipt["artifacts"]["service"]["path"])
    binaries = {"c_arm": c_arm, "c_service": c_service, "c_statistics": c_stats,
                "rust_arm": rust_arm, "rust_service": rust_service, "rust_helper": helper, "rust_statistics": rust_stats}
    actors = {name: {"path": str(path), "sha256": digest(path)} for name, path in binaries.items()}
    if any(not os.access(path, os.X_OK) for path in binaries.values()):
        raise ValueError("ARM participants must be executable")
    revision = source_revision()
    report.update(source_revision=revision, upstream=upstream, participants=actors,
                  reference_receipt_sha256=hashlib.sha256(raw).hexdigest())
    (args.output / "reference-build.json").write_bytes(raw)
    for direction, roles in (("C-to-Rust", (c_arm, rust_service, rust_stats, helper)),
                             ("Rust-to-C", (rust_arm, c_service, c_stats, None))):
        observation = report["directions"][direction] = {"status": "failed"}
        try:
            case(args.output / direction, observation, *roles, c_env, direction)
            observation["status"] = "passed"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            observation["failure"] = f"{type(error).__name__}: {error}"
    if (source_revision() != revision or recorded_source_state(receipt) != upstream
            or args.reference.read_bytes() != raw
            or any(digest(row["path"]) != row["sha256"] for row in (*reference_inputs, *actors.values()))):
        raise ValueError("an ARM comparison input changed during the run")
    return all(row["status"] == "passed" for row in report["directions"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("reference", "rust-arm", "rust-service", "rust-helper", "rust-statistics", "output"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(os, "pidfd_open"):
        parser.error("requires Linux with Unix peer credentials, procfs and pidfds")

    def interrupted(_signum, _frame):
        raise InterruptedError("ARM comparison interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    report = {"kind": "official-c-arm-daemon-ipc", "schema": 1, "status": "failed", "directions": {}}
    try:
        if run(args, report):
            report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = f"{type(error).__name__}: {error}"
    finally:
        save(args.output / "result.json", report)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
