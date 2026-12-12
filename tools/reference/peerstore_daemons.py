#!/usr/bin/env python3
"""Compare PEERSTORE replacement, iteration, monitor and recovery over Unix IPC."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import build_peerstore_client
from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import UpstreamBlocked, comparison_case, comparison_main
from daemon_compare.inputs import ClientService, ReferenceBuild, verify_digests
from daemon_compare.peerstore_contract import (
    CHECKPOINTS, CLIENTS, CONFIG, DIRECTIONS, PROFILE, RUNTIME_PREFIX, RUST_READY, RUST_TARGETS,
    MONITOR_BLOCKER, MONITOR_EXIT, SERVICES, SOCKET, affected_c_source, configuration, database_file, image_coverage,
)
from daemon_compare.processes import Harness, artifact, private_environment
from daemon_compare.sqlite_witness import MAGIC, database_witness
from linux_images import Images


def require_images(images, row, participant, direction, *, blocked=False):
    digests = {}
    for command in row["commands"]:
        if command["name"] not in SERVICES:
            continue
        ready, final = (command.get(phase, {}) for phase in CHECKPOINTS)
        crashed = blocked and command["name"] == SERVICES[0]
        if ((not crashed and ready != final) or ready.get("argv") != command["argv"] or not ready.get("binary")
                or ready["binary"]["sha256"] != participant["sha256"]):
            raise ValueError("missing or changed PEERSTORE service images: " + command["name"])
        for item in ready["mapped_files"]:
            ref = item["artifact"]
            if digests.setdefault(images.output / ref["path"], ref["sha256"]) != ref["sha256"]:
                raise ValueError("conflicting PEERSTORE mapped file: " + ref["path"])
    verify_digests(digests)
    if not blocked:
        row["linux_image_capture"] = image_coverage(direction)


def monitor_crashed(process):
    try:
        return process.wait(timeout=1) == MONITOR_EXIT
    except subprocess.TimeoutExpired:
        return False


def compare_direction(output, row, pair, *, direction, participant, images, affected):
    output.mkdir(mode=0o700)
    with TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temp:
        runtime = Path(temp)
        row.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        private = private_environment(runtime, empty_path=True)
        client_env, service_env = pair.environments(private)
        config = output / CONFIG
        socket = runtime / SOCKET
        storage = database_file(runtime, direction)
        storage.parent.mkdir(mode=0o700)
        config.write_text(configuration(runtime, storage), encoding="utf-8")
        service_options = ("-c", config, "-L", "ERROR")
        client_options = service_options if pair.c_client else (socket,)

        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)

            def start(name):
                daemon = harness.start(name, [pair.service, *service_options], env=service_env)
                harness.ready_owned_unix(daemon, socket, RUST_READY if pair.c_client else None, capture=False)
                return daemon

            def observe(daemon, name):
                args, expected = CLIENTS[name]
                logs = harness.command_logs(name, [pair.client, *client_options, *args], env=client_env)
                with logs.stdout.open("rb") as stream:
                    harness.check(name + "-exact-result", stream.read(len(expected) + 1) == expected)
                if (affected and not pair.c_client and name == "monitor-replacement"
                        and monitor_crashed(daemon["process"])):
                    harness.close_logs(daemon)
                    return True
                harness.check(name + "-original-service-alive", daemon["process"].poll() is None,
                              {"pid": daemon["row"]["pid"]})
                return False

            def stop(daemon):
                harness.finish(daemon, require_stop=True)
                harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(socket))

            harness.check("storage-starts-empty", not os.path.lexists(storage))
            daemon = start(SERVICES[0])
            observe(daemon, "store-first")
            # Both implementations have reached the SQLite backend now.
            harness.capture_images(daemon, CHECKPOINTS[0])
            observe(daemon, "read-first")
            blocked = observe(daemon, "monitor-replacement")
            if blocked:
                if socket.is_socket():
                    socket.unlink()
            else:
                observe(daemon, "read-replacement")
                stop(daemon)
            with database_witness(storage) as original:
                harness.check("configured-storage-is-sqlite", original["header"] == MAGIC.hex(), original)
                harness.check("configuration-before-restart-unchanged", harness.configurations_unchanged())
                daemon = start(SERVICES[1])
                observe(daemon, "read-after-restart")
                harness.capture_images(daemon, CHECKPOINTS[0])
                with database_witness(storage) as reopened:
                    harness.check("restarted-original-sqlite-database", reopened == original, reopened)
            stop(daemon)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", row["owned_runtime_removed"])
    if images is not None:
        require_images(images, row, participant, direction, blocked=blocked)
    if blocked:
        raise UpstreamBlocked(MONITOR_BLOCKER)


def run(args, report):
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in logs.items() if path is not None}
    if supplied not in (set(), set(logs)) or (args.capture_linux_images and not supplied):
        raise ValueError("PEERSTORE image capture requires both Rust build logs")
    build_digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs) if supplied else {}
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    probe_output = args.output / "c-client"
    actors = {"c_client": build_peerstore_client.build(reference, probe_output),
              "c_service": reference.executables["service"], **rust}
    receipt = probe_output / "build-result.json"
    report["c_client_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, actors)
    images = Images(args.output, with_argv=True) if args.capture_linux_images else None
    for direction, (client, service) in DIRECTIONS.items():
        with comparison_case(report["directions"], direction) as row:
            pair = ClientService(actors[client], actors[service], client == "c_client", reference.environment)
            compare_direction(args.output / direction, row, pair, direction=direction,
                              participant=report["participants"][service], images=images, affected=affected_c_source(report))
    inputs.verify()
    verify_digests(build_digests)
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("PEERSTORE C probe build receipt changed during comparison")


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain live mappings for both PEERSTORE service epochs")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, add_options=add_options))
