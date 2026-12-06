#!/usr/bin/env python3
"""Exercise official C and Rust ARM executables in both directions on Linux."""

import os
from pathlib import Path
import select
import signal
import socket
import tempfile
import time
from contextlib import contextmanager

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.inputs import ClientServiceComparison, ReferenceBuild, verify_digests
from daemon_compare.processes import Harness, artifact, private_environment, signal_owned
from linux_images import Images
from statistics_storage_probe import (CONFIRM, COUNTER, DISCONNECT, END, GET,
                                      PEER_CREDENTIALS, PERSISTENT, exchange,
                                      frame, header_only, names, update, value)
from statistics_storage_probe import TIMEOUT as STATISTICS_PROBE_TIMEOUT

RUST_TARGETS = {
    "rust_client": ("bin", "gnunet-arm", "apps/gnunet-arm/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-arm", "apps/gnunet-service-arm/Cargo.toml"),
    "rust_helper": ("bin", "gnunet-arm-spawn-helper", "adapters/arm-client-std/Cargo.toml"),
}
OBSERVATION_TIMEOUT = 10
POLL_INTERVAL = .02


def bind_cargo(args, report, actors):
    sources = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    if not any(sources.values()):
        return {}
    if not all(sources.values()):
        raise ValueError("ARM comparison requires Cargo logs for all three Rust ARM participants")
    return bind_build_logs(args.output, report, actors, RUST_TARGETS, sources)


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
    return {"pid": pid, "uid": uid}


class ArmHarness(Harness):
    def observe_images(self, row, phase, executable, exited):
        if self.images is None:
            return
        try:
            row[phase] = self.images.capture_live(row["pid"], executable, exited=exited, with_argv=True)
        except InterruptedError:
            raise
        except (OSError, ValueError) as error:
            row[phase] = {"unavailable": str(error)}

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


def wait_for_manager_exit(process, *, timeout=OBSERVATION_TIMEOUT, poll_interval=POLL_INTERVAL):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (status := manager_exit(process)) is not None:
            return status
        time.sleep(max(0, min(poll_interval, deadline - time.monotonic())))
    raise TimeoutError("ARM did not exit after shutdown")


def observed_peer(path, process, *, timeout=OBSERVATION_TIMEOUT, poll_interval=POLL_INTERVAL):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if manager_exit(process) is not None:
            raise ValueError(f"ARM exited before {path.name} was ready")
        if (peer := socket_peer(path)) is not None:
            return peer
        time.sleep(max(0, min(poll_interval, deadline - time.monotonic())))
    raise TimeoutError(f"no listener at {path}")


def retired(pidfd, timeout=0):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return any(events & select.POLLIN for _, events in poll.poll(timeout * 1000))


@contextmanager
def owned_children(harness):
    """Close pidfds and retire only children whose parent was verified."""
    children = []
    try:
        yield children
    finally:
        harness.cleanup()
        for name, pidfd in children:
            try:
                if not retired(pidfd):
                    harness.cleanup_errors.append({"name": name, "error": "managed child needed forced cleanup"})
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    if not retired(pidfd, 5):
                        harness.cleanup_errors.append({"name": name, "error": "managed child remains live"})
            finally:
                os.close(pidfd)
    if harness.cleanup_errors:
        raise RuntimeError("ARM process cleanup failed")


def statistics_status(service, status):
    return b"statistics (binary='" + os.fsencode(service) + b"', status=" + status + b")\n"


def observe_managed_child(harness, name, stats, process, service, children, *,
                          timeout=OBSERVATION_TIMEOUT, poll_interval=POLL_INTERVAL):
    """Bind the socket to the configured child and transfer its pidfd to cleanup."""
    peer = observed_peer(stats, process, timeout=timeout, poll_interval=poll_interval)
    pid = peer["pid"]
    pidfd = os.pidfd_open(pid)
    ownership = name, pidfd
    try:
        parent = next(int(line.split()[1]) for line in Path(f"/proc/{pid}/status").read_bytes().splitlines()
                      if line.startswith(b"PPid:"))
        harness.check(name + "-managed-child",
                      socket_peer(stats) == peer and parent == process.pid and not retired(pidfd),
                      {**peer, "ppid": parent})
        # Only a proven child may be signalled through this descriptor.
        children.append(ownership)
    finally:
        if ownership not in children:
            os.close(pidfd)
    actual, expected = os.stat(f"/proc/{pid}/exe"), service.stat()
    harness.check(name + "-managed-executable",
                  (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino) and not retired(pidfd),
                  {"pid": pid, "device": [os.major(actual.st_dev), os.minor(actual.st_dev)],
                   "inode": actual.st_ino})
    record = {"start": name, **peer, "parent": process.pid, "executable": str(service)}
    return pid, pidfd, record


def statistics_readback(harness, name, stats, pid, transcripts, *, initialize=False,
                        timeout=STATISTICS_PROBE_TIMEOUT):
    transcript = {"exchanges": []}
    transcripts[name] = transcript
    steps = [(frame(GET, names(COUNTER)), [value(COUNTER, True), header_only(END)]),
             (frame(DISCONNECT), [header_only(CONFIRM)])]
    if initialize:
        steps.insert(0, (update(COUNTER, PERSISTENT), []))
    exchange(stats, pid, steps, transcript, timeout=timeout)
    harness.check(name + "-statistics-readback", True)


def observe_retirement(harness, name, stats, pidfd, record, *, timeout=OBSERVATION_TIMEOUT):
    harness.check(name + "-child-retired", retired(pidfd, timeout))
    harness.check(name + "-statistics-socket-removed", not os.path.lexists(stats))
    record["retired_by"] = name


def write_config(path, runtime, service, helper, *, on_demand=False):
    states = [runtime, path, service, helper]
    if any("\n" in str(value) or "\r" in str(value) for value in states if value is not None):
        raise ValueError("ARM configuration paths must fit on one line")
    activation, explicit = ("YES", "NO") if on_demand else ("NO", "YES")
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
START_ON_DEMAND = {activation}
NOARMBIND = {explicit}
DISABLE_SOCKET_FORWARDING = {explicit}
UNIXPATH = {runtime / 'statistics.sock'}
DATABASE = {runtime / 'statistics.dat'}
PORT = 0
HOSTNAME = localhost
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""" + (f"[arm-rust]\nSPAWN_HELPER = {helper}\n" if helper is not None else ""), encoding="utf-8")


def image_coverage(report, participants, config, *, c_client):
    manager_role, child_role = ("rust_service", "rust_statistics") if c_client else ("c_service", "c_statistics")
    matched, failures, one_shot = {}, [], []

    def qualify(name, row, role, executable, argv=None):
        ready, final = (row.get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        participant = participants[role]
        reason = ready.get("unavailable") or final.get("unavailable")
        if not reason:
            if "binary" not in ready or "binary" not in final:
                reason = "missing live image snapshot"
            elif ready != final:
                reason = "mapped images or arguments changed between observations"
            elif executable != participant["path"] or ready["binary"]["sha256"] != participant["sha256"]:
                reason = "mapped executable differs from the bound participant"
            elif argv is not None and ready.get("argv") != argv:
                reason = "observed arguments differ from the launched command"
            elif argv is None:
                actual = ready.get("argv", [])
                if (not actual or actual[0] != executable
                        or ("-c", str(config)) not in zip(actual[1:], actual[2:])):
                    reason = "managed child arguments do not select the configured service"
        if reason:
            failures.append({"name": name, "reason": reason})
        else:
            matched[name] = role

    for row in report["commands"]:
        if row["one_shot"]:
            one_shot.append(row["name"])
        else:
            qualify(row["name"], row, manager_role, row["argv"][0], row["argv"])
    for row in report["children"]:
        qualify(row["start"], row, child_role, row["executable"])
    return {"status": "incomplete" if failures else "matched", "matched": matched,
            "unobserved_one_shot": one_shot, "failures": failures}


def case(output, report, pair, service, helper, *, participants, images=None):
    output.mkdir()
    client, manager = pair.client, pair.service
    with tempfile.TemporaryDirectory(prefix="gn-arm-", dir="/tmp") as owned:
        runtime = Path(owned)
        report.update(owned_runtime=str(runtime), owned_uid=os.geteuid(), linux_image_capture={
            "status": "not-requested" if images is None else "incomplete",
        })
        arm, stats = runtime / "arm.sock", runtime / "statistics.sock"
        env = private_environment(runtime)
        client_env, server_env = pair.environments(env)
        harness = ArmHarness(output, client_env, images, report=report)
        report.update(children=[], statistics={})
        config = output / "arm.conf"
        write_config(config, runtime, service, helper)
        report["configuration"] = harness.record_configuration(config)

        def command(name, *options):
            return harness.command(name, [client, "-c", config, "-L", "ERROR", "-q", "-T", "5s", *options],
                                   timeout=8)

        def list_service(name, status):
            observed = command(name, "-a", "-I")
            expected = statistics_status(service, status)
            harness.check(name + "-status", observed == expected, os.fsdecode(observed))

        def start_child(name, process):
            harness.check(name + "-silent", command(name, "-i", "statistics") == b"")
            pid, pidfd, record = observe_managed_child(harness, name, stats, process, service, children)
            record["configuration"] = report["configuration"]
            report["children"].append(record)
            harness.observe_images(record, "ready_images", service, lambda: retired(pidfd))
            list_service(name + "-list", b"started")
            return pid, pidfd, record

        with owned_children(harness) as children:
            for generation in ("initial", "restarted"):
                owned_arm = harness.start(generation + "-arm", [manager, "-c", config, "-L", "ERROR"],
                                          env=server_env)
                process = owned_arm["process"]
                peer = observed_peer(arm, process)
                harness.check(generation + "-arm-listening", peer["pid"] == process.pid, peer)
                harness.observe_images(owned_arm["row"], "ready_images", manager,
                                       lambda: manager_exit(process) is not None)
                list_service(generation + "-list", b"stopped")
                pid, pidfd, record = start_child(generation + "-start", process)
                statistics_readback(harness, generation, stats, pid, report["statistics"],
                                    initialize=generation == "initial")
                if generation == "initial":
                    harness.observe_images(record, "pre_stop_images", service, lambda: retired(pidfd))
                    harness.check("stop-silent", command("stop", "-k", "statistics") == b"")
                    observe_retirement(harness, "stop", stats, pidfd, record)
                    list_service("after-stop-list", b"finished")
                    pid, pidfd, record = start_child("restart-child", process)
                    statistics_readback(harness, "after-child-restart", stats, pid, report["statistics"])
                name = generation + "-shutdown"
                harness.observe_images(record, "pre_stop_images", service, lambda: retired(pidfd))
                harness.observe_images(owned_arm["row"], "pre_stop_images", manager,
                                       lambda: manager_exit(process) is not None)
                harness.check(name + "-silent", command(name, "-e") == b"")
                status = wait_for_manager_exit(process)
                harness.check(name + "-arm-exit", status.si_code == os.CLD_EXITED and status.si_status == 0,
                              {"code": status.si_code, "status": status.si_status})
                observe_retirement(harness, name, stats, pidfd, record)
                harness.check(name + "-arm-socket-removed", not os.path.lexists(arm))
                process.wait()
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
    report["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", report["owned_runtime_removed"])
    if images is not None:
        report["linux_image_capture"] = image_coverage(report, participants, config, c_client=pair.c_client)


def run(args, report):
    reference = ReferenceBuild.load(args.reference, "arm", expected_origin=args.expect_origin)
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    rust_stats = args.rust_statistics.resolve(strict=True)
    cargo = bind_cargo(args, report, rust)
    c_stats = reference.statistics["service"]
    actors = ClientServiceComparison(reference, rust["rust_client"], rust["rust_service"])
    inputs = actors.bind(args.output, report, c_statistics=c_stats, rust_helper=rust["rust_helper"], rust_statistics=rust_stats)
    images = Images(args.output) if args.capture_linux_images else None
    for direction in DIRECTIONS:
        arm = actors.pair(direction)
        with comparison_case(report["directions"], direction) as observation:
            case(args.output / direction, observation, arm, rust_stats if arm.c_client else c_stats,
                 rust["rust_helper"] if arm.c_client else None, participants=report["participants"], images=images)
    inputs.verify()
    verify_digests(cargo)


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain live executable mappings for ARM and its managed STATISTICS children")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "arm", run,
                                     actors=("rust-client", "rust-service", "rust-helper", "rust-statistics"),
                                     pidfds=True, add_options=add_options))
