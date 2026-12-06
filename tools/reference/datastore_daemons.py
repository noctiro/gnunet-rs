#!/usr/bin/env python3
"""Compare normal DATASTORE backup clients and SQLite services over private Unix IPC."""
from contextlib import contextmanager
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.datastore_contract import (
    BACKUPS, CLIENTS, CONFIG, DATASTORE_SERVICES, PROFILE, RUNTIME_PREFIX,
    RUST_TARGETS, SERVICE_ROLES, SQLITE_MAGIC, SQLITE_PLUGIN, STATISTICS,
    configuration, database_file,
)
from daemon_compare.inputs import ClientServiceComparison, ReferenceBuild, verify_digests
from daemon_compare.processes import Harness, artifact, private_environment
from daemon_compare.profiles import DIRECTIONS
from reference.build_targets import PLUGIN_DIR, SQ_LIBRARY
from reference.layout import UTIL_LIBRARY
from linux_images import Images


@contextmanager
def database_witness(database):
    """Bind a SQLite header to the original regular file and keep its inode live."""
    def open_file(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(database, "rb", opener=open_file) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("DATASTORE SQLite database is not a regular file")
        header = stream.read(len(SQLITE_MAGIC))
        if not os.path.samestat(info, database.stat(follow_symlinks=False)):
            raise ValueError("DATASTORE SQLite database path changed during readback")
        yield {"path": str(database), "device": [os.major(info.st_dev), os.minor(info.st_dev)],
               "inode": info.st_ino, "header": header.hex()}


def require_images(output, row, participants, reference, direction):
    expected = SERVICE_ROLES[direction]
    clients = [command.name for command in CLIENTS]
    rows = {command["name"]: command for command in row["commands"]}
    if len(rows) != len(row["commands"]) or rows.keys() != expected.keys() | set(clients):
        raise ValueError("unexpected DATASTORE capture process set")
    prefix = Path(reference.receipt["prefix"])
    library_dir = prefix / "lib"
    plugin = prefix / PLUGIN_DIR / SQLITE_PLUGIN
    official_digests = {digest for path, digest in reference.digests.items()
                        if path.name.startswith("libgnunet")}
    retained = {}
    for name, role in expected.items():
        command = rows[name]
        actor = participants[role]
        ready, final = (command.get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        if "binary" not in ready or ready != final:
            reason = ready.get("unavailable") or final.get("unavailable") or "missing or changed mappings"
            raise ValueError(f"DATASTORE {name} image capture incomplete: {reason}")
        if (command["one_shot"] or command["argv"][0] != actor["path"]
                or ready.get("argv") != command["argv"] or ready["binary"]["sha256"] != actor["sha256"]):
            raise ValueError(f"DATASTORE {name} mapped a different executable")
        binary, *mappings = ready["mapped_files"]
        loaded = {entry["artifact"]["path"]: entry["artifact"]["sha256"] for entry in mappings}
        if (binary["artifact"] != ready["binary"] or binary["mapped_path"] != actor["path"]
                or loaded != ready["loaded_files"]):
            raise ValueError(f"DATASTORE {name} mappings differ from retained executable files")
        official = set()
        for mapped in mappings:
            path, digest = Path(mapped["mapped_path"]), mapped["artifact"]["sha256"]
            if path.name.startswith("libgnunet") or digest in official_digests:
                allowed_path = path == plugin and role == "c_service"
                if (role.startswith("rust_") or (path.parent != library_dir and not allowed_path)
                        or reference.digests.get(path) != digest):
                    raise ValueError(f"DATASTORE {name} mapped an unbound GNUnet library: {path}")
                official.add(path.name.split(".so", 1)[0])
        required = set() if role.startswith("rust_") else {UTIL_LIBRARY[1]}
        if role == "c_service":
            required.update((SQ_LIBRARY[1], SQLITE_PLUGIN.removesuffix(".so")))
        if not required <= official:
            raise ValueError(f"DATASTORE {name} did not map its required C libraries and plugin")
        for path, digest in {**loaded, ready["binary"]["path"]: ready["binary"]["sha256"]}.items():
            if retained.setdefault(output / path, digest) != digest:
                raise ValueError(f"conflicting retained DATASTORE image: {path}")
    verify_digests(retained)
    row["linux_image_capture"] = {"status": "matched", "matched": expected, "unobserved_one_shot": clients}


def compare_direction(output, row, pair, statistics, *, direction, reference, participants, images):
    output.mkdir(mode=0o700)
    with TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary:
        runtime = Path(temporary)
        row.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        private = private_environment(runtime, empty_path=True)
        client_env, service_env = pair.environments(private)
        database = database_file(runtime, direction)
        database.parent.mkdir(mode=0o700)
        config = output / CONFIG
        config.write_text(configuration(runtime, database), encoding="utf-8")
        options = ("-c", config, "-L", "ERROR")
        empty, insert, stored, restored = CLIENTS
        seed = output / insert.filename
        seed.write_bytes(BACKUPS[insert.filename])

        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)
            row["fixture"] = artifact(seed, output)

            def start(name, binary, socket, ready=None):
                daemon = harness.start(name, [binary, *options], env=service_env)
                harness.ready_owned_unix(daemon, socket, ready, capture=False)
                return daemon, socket

            def stop(owned):
                daemon, socket = owned
                harness.finish(daemon, require_stop=True)
                harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(socket))

            def command(step):
                path = output / step.filename
                harness.command_logs(step.name, [pair.client, *options, step.flag, "--file", path], env=client_env)
                return path

            def dump(step):
                path = command(step)
                expected = BACKUPS[step.filename]
                with path.open("rb") as stream:
                    exact = stream.read(len(expected) + 1) == expected
                harness.check(step.name + "-exact-backup", exact, artifact(path, output) if exact else None)

            support = None
            if not pair.c_client:
                support = start(STATISTICS, statistics, runtime / "statistics.sock")
            endpoint = runtime / "datastore.sock"
            ready = b"READY datastore sqlite\n" if pair.c_client else None
            harness.check("database-starts-empty", not os.path.lexists(database))
            daemon = start(DATASTORE_SERVICES[0], pair.service, endpoint, ready)
            dump(empty)
            # The official service owns the listener before it loads its SQLite
            # plugin. The first successful dump is the initial image checkpoint.
            harness.capture_images(daemon[0], "ready_images")
            if support is not None:
                harness.capture_images(support[0], "ready_images")
            command(insert)
            dump(stored)
            stop(daemon)
            with database_witness(database) as original:
                harness.check("configured-database-is-sqlite", original["header"] == SQLITE_MAGIC.hex(), original)
                harness.check("configuration-before-restart-unchanged", harness.configurations_unchanged())
                daemon = start(DATASTORE_SERVICES[1], pair.service, endpoint, ready)
                dump(restored)
                harness.capture_images(daemon[0], "ready_images")
                with database_witness(database) as reopened:
                    harness.check("restarted-original-sqlite-database", reopened == original, reopened)
            stop(daemon)
            if support is not None:
                stop(support)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    harness.check("owned-runtime-removed", row["owned_runtime_removed"])
    if images is not None:
        require_images(images.output, row, participants, reference, direction)


def run(args, report):
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    build_logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in build_logs.items() if path is not None}
    if supplied not in (set(), set(RUST_TARGETS)) or (args.capture_linux_images and not supplied):
        raise ValueError("DATASTORE image capture requires both Rust build logs")
    build_digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, build_logs) if supplied else {}
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    comparison = ClientServiceComparison(reference, rust["rust_client"], rust["rust_service"])
    statistics = reference.statistics["service"]
    inputs = comparison.bind(args.output, report, c_statistics=statistics)
    images = Images(args.output, with_argv=True) if args.capture_linux_images else None
    for direction in DIRECTIONS:
        with comparison_case(report["directions"], direction) as row:
            compare_direction(args.output / direction, row, comparison.pair(direction), statistics,
                              direction=direction, reference=reference, participants=report["participants"],
                              images=images)
    inputs.verify()
    verify_digests(build_digests)


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain live mappings for both DATASTORE service epochs and official STATISTICS")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, add_options=add_options))
