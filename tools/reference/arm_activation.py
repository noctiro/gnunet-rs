#!/usr/bin/env python3
"""Exercise official C and Rust ARM on-demand services over private Linux Unix sockets."""

import os
from pathlib import Path
import subprocess
import tempfile
import time

from arm_daemons import (ArmHarness, RUST_TARGETS, add_options, bind_cargo, image_coverage,
                         manager_exit, observed_peer, owned_children, retired, wait_for_manager_exit, write_config)
from build_reference import save
from daemon_compare.arm_activation_contract import ACTORS, COMPARISON, GENERATIONS, REFERENCE_PROFILE
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.inputs import ClientServiceComparison, ReferenceBuild, verify_digests
from daemon_compare.processes import artifact, private_environment
from linux_images import Images
from statistics_storage_probe import COUNTER, SUBSYSTEM


def unix_listener_inode(table, path):
    """Select a listening stream by exact Unix pathname, excluding accepted streams."""
    matches = []
    for line in table.splitlines()[1:]:
        fields = line.split(None, 7)
        if (len(fields) == 8 and fields[7] == os.fsencode(path) and fields[4] == b"0001"
                and int(fields[3], 16) & 0x00010000):  # SO_ACCEPTCON
            matches.append(int(fields[6]))
    if len(matches) > 1:
        raise ValueError(f"multiple Linux listeners at {path}")
    return matches[0] if matches else None


def socket_fds(pid, inode):
    link = Path(f"socket:[{inode}]")
    fds = []
    try:
        for path in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if path.readlink() == link:
                    fds.append(int(path.name))
            except FileNotFoundError:
                continue
    except (FileNotFoundError, ProcessLookupError):
        return []
    return sorted(fds)


def direct_children(pid):
    children = set()
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            children.update(map(int, (task / "children").read_bytes().split()))
        except FileNotFoundError:
            continue
    return sorted(children)


def wait_for_listener(process, path):
    table = Path("/proc/net/unix")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if manager_exit(process) is not None:
            raise ValueError(f"ARM exited before owning {path}")
        inode = unix_listener_inode(table.read_bytes(), path)
        if inode is not None and (fds := socket_fds(process.pid, inode)):
            return {"inode": inode, "pid": process.pid, "fds": fds}
        time.sleep(0.02)
    raise TimeoutError(f"ARM did not open a listener at {path}")


def listener_holders(manager, path):
    listener = wait_for_listener(manager, path)
    holders = [pid for pid in direct_children(manager.pid) if socket_fds(pid, listener["inode"])]
    return listener, holders


def statistics_argv(client, config, *options):
    return [client, "-c", config, "-L", "ERROR", "-s", SUBSYSTEM.decode(), "-n", COUNTER[0].decode(), *options]


def inherited_child(manager, path, listener, executable):
    """Bind the accepting child to the exact listening FD retained before triggering."""
    parent, inode = manager.pid, listener["inode"]
    holders = [(pid, fds) for pid in direct_children(parent) if (fds := socket_fds(pid, inode))]
    if len(holders) != 1 or wait_for_listener(manager, path) != listener:
        raise ValueError("exact dormant ARM listener was not inherited by one child")
    pid, fds = holders[0]
    pidfd = os.pidfd_open(pid)
    try:
        proc = Path(f"/proc/{pid}")
        status = dict(line.split(b":", 1) for line in (proc / "status").read_bytes().splitlines())
        uid = int(status[b"Uid"].split()[1])  # Effective owner, as checked for the connected ARM peer.
        actual = (proc / "exe").stat()
        expected = executable.stat()
        if (int(status[b"PPid"]) != parent or uid != os.geteuid() or retired(pidfd)
                or (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino)
                or socket_fds(pid, inode) != fds):
            raise ValueError("listener holder is not the configured live child of ARM")
    except BaseException:
        os.close(pidfd)
        raise
    return pidfd, {"pid": pid, "uid": uid, "parent": parent, "fds": fds, "inode": inode,
                   "device": [os.major(actual.st_dev), os.minor(actual.st_dev)], "executable_inode": actual.st_ino}


def case(output, report, pair, actors, participants, images):
    output.mkdir()
    service = Path(participants[actors.statistics_service]["path"])
    helper = Path(participants[actors.helper]["path"]) if actors.helper is not None else None
    statistics = participants[actors.statistics_client]["path"]
    with tempfile.TemporaryDirectory(prefix="gn-arm-", dir="/tmp") as owned:
        runtime = Path(owned)
        arm, stats, database = (runtime / name for name in ("arm.sock", "statistics.sock", "statistics.dat"))
        client_env, server_env = pair.environments(private_environment(runtime))
        harness = ArmHarness(output, client_env, images, report=report)
        report.update(owned_runtime=str(runtime), owned_uid=os.geteuid(), children=[], linux_image_capture={
            "status": "not-requested" if images is None else "incomplete",
        })
        config = output / "arm.conf"
        write_config(config, runtime, service, helper, on_demand=True)
        report["configuration"] = harness.record_configuration(config)

        def arm_command(name, *options):
            return harness.command(name, [pair.client, "-c", config, "-L", "ERROR", "-q", "-T", "5s", *options],
                                   timeout=8)

        def list_service(name, status):
            observed = arm_command(name, "-a", "-I")
            expected = f"statistics (binary='{service}', status={status})\n".encode()
            harness.check(name + "-status", observed == expected, os.fsdecode(observed))

        def statistic(name, expected, *options):
            observed = harness.command(name, statistics_argv(statistics, config, *options), timeout=8)
            harness.check(name + "-output", observed == expected, os.fsdecode(observed))

        expected_value = f"{COUNTER[1]:16}\n".encode()
        with owned_children(harness) as children:
            harness.check("initial-database-absent", not os.path.lexists(database))
            for generation in GENERATIONS:
                name = generation + "-arm"
                owner = harness.start(name, [pair.service, "-c", config, "-L", "ERROR"], env=server_env)
                manager = owner["process"]
                peer = observed_peer(arm, manager)
                harness.check(name + "-listening", peer["pid"] == manager.pid, peer)
                harness.observe_images(owner["row"], "ready_images", pair.service,
                                       lambda: manager_exit(manager) is not None)
                list_service(generation + "-list", "stopped")
                # A probing connect would start the service. Observe the kernel listener without opening it.
                listener, holders = listener_holders(manager, stats)
                harness.check(generation + "-dormant-listener", not holders, {**listener, "children": holders})
                name = generation + "-trigger"
                statistic(name, b"" if generation == "initial" else expected_value, "-q")
                pidfd, observed = inherited_child(manager, stats, listener, service)
                children.append((name, pidfd))
                record = {"start": name, **observed, "executable": str(service), "configuration": report["configuration"]}
                report["children"].append(record)
                harness.check(generation + "-inherited-listener", True, observed)
                harness.observe_images(record, "ready_images", service, lambda: retired(pidfd))
                list_service(generation + "-active-list", "started")
                if generation == "initial":
                    statistic("initial-set", b"", "-p", str(COUNTER[1]))
                    statistic("initial-get", expected_value, "-q")
                name = generation + "-shutdown"
                harness.observe_images(record, "pre_stop_images", service, lambda: retired(pidfd))
                harness.observe_images(owner["row"], "pre_stop_images", pair.service,
                                       lambda: manager_exit(manager) is not None)
                harness.check(name + "-silent", arm_command(name, "-e") == b"")
                status = wait_for_manager_exit(manager)
                harness.check(name + "-arm-exit", status.si_code == os.CLD_EXITED and status.si_status == 0,
                              {"code": status.si_code, "status": status.si_status})
                harness.check(generation + "-child-retired", retired(pidfd, 10))
                harness.check(generation + "-statistics-socket-removed", not os.path.lexists(stats))
                harness.check(generation + "-arm-socket-removed", not os.path.lexists(arm))
                record["retired_by"] = name
                manager.wait()
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
    report["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", report["owned_runtime_removed"])
    if images is not None:
        report["linux_image_capture"] = image_coverage(report, participants, config, c_client=pair.c_client)


def completed_command(command):
    return not command["timed_out"] and command["exit_code"] >= 0


def observe_missing_config(harness, row, pair, server_env, runtime):
    row["configurations"] = configurations = {}
    for name, actor, options, env in (("client", pair.client, ("-T", "5s", "-I"), harness.env),
                                      ("daemon", pair.service, (), server_env)):
        config = runtime / f"missing-{name}.conf"
        configurations[name] = observed = {"exists_before": os.path.lexists(config)}
        if observed["exists_before"]:
            raise ValueError("missing configuration fixture exists before the command")
        harness.command_logs(name, [actor, "-c", config, "-L", "ERROR", *options], expected=None, timeout=8, env=env)
        observed["exists_after"] = os.path.lexists(config)
    if not all(completed_command(command) for command in harness.commands):
        raise ValueError("a configuration trial did not reach a normal exit")


def observe_missing_service(harness, row, pair, server_env, runtime, managed):
    service, helper, statistics = managed
    config = harness.output / "arm.conf"
    arm, stats = runtime / "arm.sock", runtime / "statistics.sock"
    write_config(config, runtime, service, helper, on_demand=True)
    row["configuration"] = harness.record_configuration(config)
    with owned_children(harness) as children:
        owner = harness.start("arm", [pair.service, "-c", config, "-L", "ERROR"], env=server_env)
        manager = owner["process"]
        peer = observed_peer(arm, manager)
        if peer["pid"] != manager.pid:
            raise ValueError("private ARM listener belongs to another process")
        row["manager_peer"] = peer
        listener, holders = listener_holders(manager, stats)
        row["dormant_before"] = {**listener, "children": holders}
        if holders:
            raise ValueError("STATISTICS listener already has a managed child")

        argv = [pair.client, "-c", config, "-L", "ERROR", "-T", "5s"]
        harness.command_logs("missing-service", [*argv, "-i", "gnunet-test-unconfigured-service"],
                             expected=None, timeout=8)
        missing = harness.commands[-1]
        after, holders = listener_holders(manager, stats)
        row["dormant_after"] = {**after, "children": holders}
        if after != listener or holders:
            raise ValueError("unknown service request changed the original dormant listener")

        trigger = "recovery-get"
        observed = harness.command(trigger, statistics_argv(statistics, config, "-q"), timeout=8)
        harness.check(trigger + "-output", observed == b"", os.fsdecode(observed))
        pidfd, child = inherited_child(manager, stats, listener, service)
        children.append((trigger, pidfd))
        row["activated_child"] = child
        harness.command("shutdown", [*argv, "-e"], timeout=8)
        status = wait_for_manager_exit(manager)
        row["manager_exit"] = {"code": status.si_code, "status": status.si_status}
        manager.wait()
        row.update(child_retired=retired(pidfd, 10), arm_socket_removed=not os.path.lexists(arm),
                   statistics_socket_removed=not os.path.lexists(stats))
        if not (status.si_code == os.CLD_EXITED and status.si_status == 0 and row["child_retired"]
                and row["arm_socket_removed"] and row["statistics_socket_removed"]):
            raise ValueError("activated manager or child did not retire cleanly")
        if not completed_command(missing):
            raise ValueError("unknown service trial did not reach a normal exit")


def observe_startup_failure(output, row, pair, managed=None):
    """Record outcomes and listener recovery without assigning conformance."""
    row.update(status="incomplete", directory=output.name)
    runtime = None
    try:
        output.mkdir()
        with tempfile.TemporaryDirectory(prefix="gn-arm-", dir="/tmp") as owned:
            runtime = Path(owned)
            client_env, server_env = pair.environments(private_environment(runtime))
            harness = ArmHarness(output, client_env, report=row)
            if managed is None:
                with harness:
                    observe_missing_config(harness, row, pair, server_env, runtime)
            else:
                observe_missing_service(harness, row, pair, server_env, runtime, managed)
        row["status"] = "observed"
    except InterruptedError:
        row["failure"] = "observation interrupted"
        raise
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        row["failure"] = f"{type(error).__name__}: {error}"
    finally:
        if runtime is not None:
            row["owned_runtime_removed"] = not os.path.lexists(runtime)


def capture_startup_failures(output, report, actors):
    output.mkdir()
    participants = report["participants"]
    services = {direction: {"status": "not-run", "client": roles.arm_client, "manager": roles.manager}
                for direction, roles in ACTORS.items()}
    configs = {roles.arm_client: {"status": "not-run", "client": roles.arm_client, "daemon": roles.manager}
               for roles in ACTORS.values()}
    capture = {"schema": 1, "kind": "arm-startup-failure-observations", "requirement": "startup.service-activation:case:2",
               "linux_image_capture": "not-requested",
               "missing_service": services, "missing_config": configs, "participants": participants,
               **{key: report[key] for key in ("source_revision", "reference_build_kind", "reference_receipt_sha256")}}
    try:
        for direction, roles in ACTORS.items():
            pair = actors.pair(direction)
            service = Path(participants[roles.statistics_service]["path"])
            helper = Path(participants[roles.helper]["path"]) if roles.helper is not None else None
            statistics = participants[roles.statistics_client]["path"]
            observe_startup_failure(output / ("missing-service-" + direction), services[direction], pair,
                                    managed=(service, helper, statistics))
            observe_startup_failure(output / ("missing-config-" + roles.arm_client), configs[roles.arm_client], pair)
    finally:
        save(output / "result.json", capture)


def run(args, report):
    reference = ReferenceBuild.load(args.reference, REFERENCE_PROFILE, expected_origin=args.expect_origin)
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    cargo = bind_cargo(args, report, rust)
    actors = ClientServiceComparison(reference, rust["rust_client"], rust["rust_service"])
    inputs = actors.bind(args.output, report, rust_helper=rust["rust_helper"],
                         c_statistics=reference.statistics["service"], c_statistics_client=reference.statistics["client"],
                         rust_statistics=args.rust_statistics.resolve(strict=True),
                         rust_statistics_client=args.rust_statistics_client.resolve(strict=True))
    images = Images(args.output) if args.capture_linux_images else None
    for direction, roles in ACTORS.items():
        with comparison_case(report["directions"], direction) as observation:
            case(args.output / direction, observation, actors.pair(direction), roles, report["participants"], images)
    if args.capture_startup_failures:
        capture_startup_failures(args.output / "startup-failures", report, actors)
    inputs.verify()
    verify_digests(cargo)


def activation_options(parser):
    add_options(parser)
    parser.add_argument("--capture-startup-failures", action="store_true",
                        help="Retain independent observations for unknown service and missing configuration")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, COMPARISON, run, pidfds=True, add_options=activation_options,
                                     actors=("rust-client", "rust-service", "rust-helper", "rust-statistics",
                                             "rust-statistics-client")))
