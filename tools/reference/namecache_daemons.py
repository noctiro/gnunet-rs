#!/usr/bin/env python3
"""Compare official NAMECACHE clients and SQLite daemons through restart."""
import os
from pathlib import Path
import tempfile

import build_namecache_client
from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.inputs import ClientService, ReferenceBuild, verify_digests
from daemon_compare.namecache_contract import (
    CHECKPOINTS, CONFIG, DIRECTIONS, FIRST, PROFILE, REPLACEMENT, REQUESTS, RESTART_CHECKS,
    RUNTIME_PREFIX, RUST_TARGETS, SERVICES, SOCKET, configuration, database_file,
    observe_client as observe,
)
from daemon_compare.processes import Harness, artifact, private_environment
from daemon_compare.sqlite_witness import MAGIC, database_open_by, database_witness
from linux_images import Images


def require_images(images, row, service_role, participant):
    commands = [command for command in row["commands"] if not command["one_shot"]]
    if tuple(command["name"] for command in commands) != SERVICES:
        raise ValueError("wrong NAMECACHE service epoch order")
    retained = {}
    for command in commands:
        ready, final = (command.get(phase, {}) for phase in CHECKPOINTS)
        if (ready != final or ready.get("argv") != command["argv"] or not ready.get("binary")
                or command["argv"][0] != participant["path"]
                or ready["binary"]["sha256"] != participant["sha256"]):
            raise ValueError("missing or changed NAMECACHE service images: " + command["name"])
        for item in ready["mapped_files"]:
            ref = item["artifact"]
            if retained.setdefault(images.output / ref["path"], ref["sha256"]) != ref["sha256"]:
                raise ValueError("conflicting NAMECACHE mapped file: " + ref["path"])
    verify_digests(retained)
    row["linux_image_capture"] = {
        "status": "matched", "matched": dict.fromkeys(SERVICES, service_role),
        "unobserved_one_shot": [command["name"] for command in row["commands"] if command["one_shot"]],
    }


def compare_direction(output, row, pair, c_client, rust_client, *, service_role, participant, images):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary:
        runtime = Path(temporary)
        row.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        private = private_environment(runtime, empty_path=True)
        client_env, service_env = pair.environments(private)
        config = output / CONFIG
        socket, database = runtime / SOCKET, database_file(runtime)
        database.parent.mkdir(mode=0o700)
        first, replacement = output / FIRST, output / REPLACEMENT
        with config.open("x", encoding="utf-8") as stream:
            stream.write(configuration(runtime))
        service_options = ["-c", config, "-L", "ERROR"]
        probe_options = ["-c", config, "--"]
        client_options = probe_options if pair.c_client else [socket]
        implementation = "c" if pair.c_client else "rust"
        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)
            observe(harness, "fixture", [c_client, *probe_options, "fixture", first, replacement],
                    "c", "fixture", private | pair.reference_environment)
            fixtures = {path: artifact(path, output) for path in (first, replacement)}
            row["blocks"] = list(fixtures.values())
            harness.check("distinct-blocks", fixtures[first]["sha256"] != fixtures[replacement]["sha256"])
            harness.check("database-starts-empty", not os.path.lexists(database))

            def start(name):
                daemon = harness.start(name, [pair.service, *service_options], env=service_env)
                harness.ready_owned_unix(daemon, socket, capture=False)
                return daemon

            def request(daemon, operation):
                name, mode, block = operation
                block = output / block
                observe(harness, name, [pair.client, *client_options, mode, block],
                        implementation, mode, client_env)
                if pair.c_client and mode == "miss":
                    # The C API also returns NULL when a nonzero-expiration reply has a bad signature.
                    observe(harness, name + "-verified", [rust_client, socket, mode, block],
                            "rust", mode, private)
                process = daemon["process"]
                harness.check(name + "-original-service-alive", process.poll() is None,
                              {"pid": process.pid})

            def stop(daemon):
                harness.finish(daemon, require_stop=True)
                harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(socket))

            def capture_epoch(daemon, witness):
                process = daemon["process"]
                harness.check(daemon["row"]["name"] + "-opens-sqlite", database_open_by(process, witness),
                              {**witness, "owned_pid": process.pid})
                harness.capture_images(daemon, CHECKPOINTS[0])

            daemon = start(SERVICES[0])
            initial, seed, *remaining = REQUESTS[0]
            request(daemon, initial)
            request(daemon, seed)
            harness.check("configured-storage-created", database.is_file() and not database.is_symlink())
            # Verify the initial write used the database, then pin its inode across both restarts.
            with database_witness(database) as original:
                harness.check("configured-storage-is-sqlite", original["header"] == MAGIC.hex(), original)
                capture_epoch(daemon, original)
                for operation in remaining:
                    request(daemon, operation)
                stop(daemon)
                for name, operations, (config_check, identity_check) in zip(
                    SERVICES[1:], REQUESTS[1:], RESTART_CHECKS, strict=True
                ):
                    harness.check(config_check, harness.configurations_unchanged())
                    daemon = start(name)
                    first_request, *remaining = operations
                    request(daemon, first_request)
                    with database_witness(database) as reopened:
                        harness.check(identity_check, reopened == original, reopened)
                        capture_epoch(daemon, reopened)
                    for operation in remaining:
                        request(daemon, operation)
                    stop(daemon)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
            harness.check("blocks-unchanged", all(artifact(path, output) == item for path, item in fixtures.items()))
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", row["owned_runtime_removed"])
    if images is not None:
        require_images(images, row, service_role, participant)


def run(args, report):
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in logs.items() if path is not None}
    if supplied not in (set(), set(logs)) or (args.capture_linux_images and not supplied):
        raise ValueError("NAMECACHE image capture requires both Rust build logs")
    build_digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs) if supplied else {}
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    actors = {"c_client": build_namecache_client.build(reference, args.output / "c-client"),
              "c_service": reference.executables["service"], **rust}
    receipt = actors["c_client"].with_name("build-result.json")
    report["c_client_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, actors)
    images = Images(args.output, with_argv=True) if args.capture_linux_images else None
    for direction, (client, service) in DIRECTIONS.items():
        with comparison_case(report["directions"], direction) as row:
            pair = ClientService(actors[client], actors[service], client == "c_client", reference.environment)
            compare_direction(args.output / direction, row, pair, actors["c_client"], actors["rust_client"],
                              service_role=service, participant=report["participants"][service], images=images)
    inputs.verify()
    verify_digests(build_digests)
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("NAMECACHE C probe build receipt changed during comparison")


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain live mappings for the three NAMECACHE service epochs")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, add_options=add_options))
