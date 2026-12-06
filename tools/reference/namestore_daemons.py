#!/usr/bin/env python3
"""Compare NAMESTORE record publication, iteration and restart over private Unix IPC."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.inputs import ClientServiceComparison, ReferenceBuild, verify_digests
from daemon_compare.namestore_contract import (
    ACTORS, CHECKPOINTS, CLIENTS, CONFIG, DIRECTIONS, EPOCHS, PROFILE, RUNTIME_PREFIX,
    RUST_TARGETS, SQLITE_PLUGIN, ZONE_CREATE, arguments, configuration, database_file,
    exact_recordlines, image_coverage, service_roles, socket_file,
)
from daemon_compare.processes import Harness, private_environment
from daemon_compare.sqlite_witness import MAGIC, database_open_by, database_witness
from linux_images import Images
from reference.build_targets import SQ_LIBRARY
from reference.layout import UTIL_LIBRARY


def require_images(output, row, participants, reference, direction):
    if tuple(command["name"] for command in row["commands"]) != ACTORS:
        raise ValueError("wrong NAMESTORE actor order")
    roles = service_roles(direction)
    library_dir = Path(reference.receipt["prefix"]) / "lib"
    official_digests = {digest for path, digest in reference.digests.items()
                        if path.name.startswith("libgnunet")}
    retained = {}
    for command in row["commands"]:
        name = command["name"]
        if name not in roles:
            continue
        role = roles[name]
        actor = participants[role]
        ready, final = (command.get(phase, {}) for phase in CHECKPOINTS)
        if not ready.get("binary") or ready != final:
            reason = ready.get("unavailable") or final.get("unavailable") or "missing or changed mappings"
            raise ValueError(f"NAMESTORE {name} image capture incomplete: {reason}")
        binary, *mappings = ready["mapped_files"]
        loaded = {entry["artifact"]["path"]: entry["artifact"]["sha256"] for entry in mappings}
        if (command["one_shot"] or command["argv"][0] != actor["path"] or ready["argv"] != command["argv"]
                or ready["binary"]["sha256"] != actor["sha256"] or binary["artifact"] != ready["binary"]
                or binary["mapped_path"] != actor["path"] or loaded != ready["loaded_files"]):
            raise ValueError(f"NAMESTORE {name} mapped files differ from its original actor")
        mapped_official = set()
        for entry in mappings:
            path, digest = Path(entry["mapped_path"]), entry["artifact"]["sha256"]
            if path.name.startswith("libgnunet") or digest in official_digests:
                if (role.startswith("rust_") or (path.parent != library_dir and path not in reference.plugins)
                        or reference.digests.get(path) != digest):
                    raise ValueError(f"NAMESTORE {name} mapped an unbound GNUnet library: {path}")
                mapped_official.add(path.name.split(".so", 1)[0])
        required = set() if role.startswith("rust_") else {UTIL_LIBRARY[1]}
        if role == "c_service":
            required.update((SQ_LIBRARY[1], SQLITE_PLUGIN.removesuffix(".so")))
        if not required <= mapped_official:
            raise ValueError(f"NAMESTORE {name} did not map the required official libraries and plugin")
        for path, digest in {**loaded, binary["artifact"]["path"]: actor["sha256"]}.items():
            if retained.setdefault(output / path, digest) != digest:
                raise ValueError(f"conflicting retained NAMESTORE image: {path}")
    verify_digests(retained)
    row["linux_image_capture"] = image_coverage(direction)


def compare_direction(output, row, pair, identity_cli, identity_service, *, direction, reference, participants, images):
    output.mkdir(mode=0o700)
    with TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary:
        runtime = Path(temporary)
        row.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        private = private_environment(runtime, empty_path=True)
        client_env, service_env = pair.environments(private)
        database = database_file(runtime)
        database.parent.mkdir(mode=0o700)
        config = output / CONFIG
        with config.open("x", encoding="utf-8") as stream:
            stream.write(configuration(runtime))
        options = ("-c", config, "-L", "ERROR")
        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)

            def start(epoch):
                active = []
                for name, binary, environment in zip(epoch, (identity_service, pair.service), (client_env, service_env)):
                    daemon = harness.start(name, [binary, *options], env=environment)
                    harness.ready_owned_unix(daemon, socket_file(runtime, name), capture=False)
                    active.append(daemon)
                return active

            def stop(active):
                for daemon in reversed(active):
                    name = daemon["row"]["name"]
                    harness.finish(daemon, require_stop=True)
                    harness.check(name + "-socket-removed", not os.path.lexists(socket_file(runtime, name)))

            def command(active, operation):
                binary = identity_cli if operation == ZONE_CREATE else pair.client
                logs = harness.command_logs(operation.name, [binary, *options, *arguments(operation)], env=client_env)
                if operation.records is not None:
                    with logs.stdout.open("rb") as stream:
                        stdout = stream.read(4097)
                    harness.check(operation.name + "-exact-records",
                                  len(stdout) <= 4096 and exact_recordlines(stdout, operation.records))
                identity, namestore = (daemon["process"] for daemon in active)
                harness.check(operation.name + "-original-services-alive",
                              identity.poll() is None and namestore.poll() is None,
                              {"identity_pid": identity.pid, "namestore_pid": namestore.pid})

            def capture_epoch(active, witness):
                namestore = active[1]
                daemon = namestore["process"]
                harness.check(namestore["row"]["name"] + "-opens-sqlite", database_open_by(daemon, witness),
                              {**witness, "owned_pid": daemon.pid})
                for owned in active:
                    harness.capture_images(owned, CHECKPOINTS[0])

            harness.check("database-starts-empty", not os.path.lexists(database))
            active = start(EPOCHS[0])
            # IDENTITY is local to the CLI. Only NAMESTORE IPC crosses implementations.
            command(active, ZONE_CREATE)
            command(active, CLIENTS[0])
            with database_witness(database) as original:
                harness.check("configured-database-is-sqlite", original["header"] == MAGIC.hex(), original)
                capture_epoch(active, original)
                for operation in CLIENTS[1:-1]:
                    command(active, operation)
                stop(active)
                harness.check("configuration-before-restart-unchanged", harness.configurations_unchanged())
                active = start(EPOCHS[1])
                command(active, CLIENTS[-1])
                with database_witness(database) as reopened:
                    harness.check("restarted-original-sqlite-database", reopened == original, reopened)
                    capture_epoch(active, reopened)
                stop(active)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", row["owned_runtime_removed"])
    if images is not None:
        require_images(images.output, row, participants, reference, direction)


def run(args, report):
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in logs.items() if path is not None}
    if supplied not in (set(), set(logs)) or (args.capture_linux_images and not supplied):
        raise ValueError("NAMESTORE image capture requires all four Rust build logs")
    build_digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs) if supplied else {}
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    comparison = ClientServiceComparison(reference, rust["rust_client"], rust["rust_service"])
    identity = {"c_identity_cli": reference.executables["identity-cli"],
                "c_identity_service": reference.executables["identity-service"],
                "rust_identity_cli": rust["rust_identity_cli"], "rust_identity_service": rust["rust_identity_service"]}
    inputs = comparison.bind(args.output, report, **identity)
    images = Images(args.output, with_argv=True) if args.capture_linux_images else None
    for direction, (caller, _) in DIRECTIONS.items():
        with comparison_case(report["directions"], direction) as row:
            compare_direction(args.output / direction, row, comparison.pair(direction),
                              identity[caller + "_identity_cli"], identity[caller + "_identity_service"],
                              direction=direction, reference=reference, participants=report["participants"], images=images)
    inputs.verify()
    verify_digests(build_digests)


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain live mappings for NAMESTORE and local IDENTITY before and after restart")


if __name__ == "__main__":
    raise SystemExit(comparison_main(
        __doc__, PROFILE, run, actors=tuple(role.replace("_", "-") for role in RUST_TARGETS),
        add_options=add_options,
    ))
