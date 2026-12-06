#!/usr/bin/env python3
"""Read metadata from installed Rust URI publication using the official C APIs."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile

import build_fs_metadata_reader
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.fs_metadata_contract import (
    ACTORS, CASES, CONNECTION_ROLES, EGO, PROFILE, PUBLIC_EGO_SIZE, RUST_TARGETS, SERVICE_ROLES,
    publisher_arguments, reader_arguments, reader_stdout,
)
from daemon_compare.identity import GNUNET_BASE32
from daemon_compare.inputs import ReferenceBuild, verify_digests
from daemon_compare.linux_socket import hold_listener, observe_connection, socket_duplication
from daemon_compare.processes import Harness, artifact, private_environment
from linux_images import Images


TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from rust_build.artifacts import CargoArtifacts

MAX_CARGO_LOG = 16 * 1024 * 1024  # Frozen release evidence text bound.


def bind_cargo(args, report, actors):
    sources = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    if not any(sources.values()):
        return None
    if not all(sources.values()):
        raise ValueError("FS metadata capture requires Cargo logs for all four Rust participants")
    destination = args.output / "rust-build"
    destination.mkdir(mode=0o700)
    report["rust_build"] = {}
    digests = {}
    for role, (name, manifest) in RUST_TARGETS.items():
        original = sources[role].resolve(strict=True)
        with original.open("rb") as stream:
            raw = stream.read(MAX_CARGO_LOG + 1)
        if len(raw) > MAX_CARGO_LOG:
            raise ValueError(f"Cargo log exceeds the retained build bound: {original}")
        executable = CargoArtifacts(raw).isolated_executable("bin", name, TOOLS.parent / manifest)
        if executable.resolve(strict=True) != actors[role]:
            raise ValueError(f"{role} differs from the normal binary in its Cargo log")
        retained = destination / f"{name}.jsonl"
        with retained.open("xb") as stream:
            stream.write(raw)
        digest = hashlib.sha256(raw).hexdigest()
        report["rust_build"][role] = {"path": retained.relative_to(args.output).as_posix(), "sha256": digest}
        digests.update({original: digest, retained: digest})
    verify_digests(digests)
    return digests


def write_config(path, runtime):
    data = runtime / "data"
    data.mkdir(mode=0o700)
    config = [f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_DATA_HOME = {data}
GNUNET_USER_RUNTIME_DIR = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
"""]
    for name in ("identity", "datastore"):
        config.append(f"""[{name}]
HOSTNAME = localhost
UNIXPATH = {runtime / (name + '.sock')}
PORT = 0
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
START_ON_DEMAND = NO
""")
        if name == "datastore":
            config.append(f"DATABASE = sqlite\nQUOTA = 32 MB\n"
                          f"\n[datastore-sqlite]\nFILENAME = {data / 'datastore.db'}\n\n")
        else:
            config.append(f"\n[identity-rust]\nDIRECTORY = {data / 'identity'}\n\n")
    config.append("[statistics]\nDISABLE = YES\n")
    path.write_text("\n".join(config), encoding="utf-8")


def public_ego(path):
    prefix, suffix = f"{EGO} - ".encode("ascii"), b" - EdDSA\n"
    key_chars = 58
    with path.open("rb") as stream:
        row = stream.read(PUBLIC_EGO_SIZE + 1)
    key = row.removeprefix(prefix).removesuffix(suffix)
    if row != prefix + key + suffix or len(key) != key_chars or key.translate(None, GNUNET_BASE32):
        raise ValueError("expected one public EdDSA ego row")
    return key.decode("ascii")


def image_matches(image, participant, *, libraries=None, required=None):
    if image.get("binary", {}).get("sha256") != participant["sha256"]:
        return False
    mapped = {Path(row["mapped_path"]): row["artifact"]["sha256"]
              for row in image["mapped_files"][1:]
              if Path(row["mapped_path"]).name.startswith("libgnunet")}
    if libraries is None:
        return not mapped
    return required.items() <= mapped.items() <= libraries.items()


def observed_command(harness, name, argv, *, env, listener, endpoint, duplicate, observation):
    def observe(client, deadline):
        try:
            observation[name] = observe_connection(
                client, deadline, endpoint, listener["process"].pid, duplicate,
                lambda: harness.images.capture(client, argv[0]),
            )
        finally:
            resume()

    with hold_listener(listener["process"]) as resume:
        return harness.command_logs(name, argv, env=env, while_running=observe)


def official_libraries(reference):
    libdir = Path(reference.receipt["prefix"]) / "lib"
    libraries = {path: digest for path, digest in reference.digests.items()
                 if path.parent == libdir and path.name.startswith("libgnunet") and not path.is_symlink()}
    required = {}
    for _, stem in build_fs_metadata_reader.PROBE.libraries:
        alias = libdir / (stem + ".so")
        real = alias.resolve(strict=True)
        if libraries.get(real) != reference.digests[alias]:
            raise ValueError(f"missing staged official library: {alias}")
        required[real] = libraries[real]
    return libraries, required


def verify_images(harness, participants, listeners, connections, reference):
    libraries, required = official_libraries(reference)
    for name, (role, _) in CONNECTION_ROLES.items():
        before, after = (connections[name][phase] for phase in ("images_before", "images_after"))
        if role == "c_reader":
            # Official FS can bring in other official dependencies; every
            # GNUnet library must still belong to this staged build.
            matches = image_matches(before, participants[role], libraries=libraries, required=required)
        else:
            matches = image_matches(before, participants[role])
        harness.check(f"{name}-bound-executable-and-connection", before == after and matches)
    for name, role in SERVICE_ROLES.items():
        owned, _ = listeners[name]
        before, after = (owned["row"].get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        harness.check(f"{name}-bound-executable", before == after and image_matches(before, participants[role]))


def compare(output, row, reference, actors, participants, duplicate):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-fs-", dir="/tmp") as scratch:
        runtime = Path(scratch)
        env = private_environment(runtime) | {"TMPDIR": str(runtime)}
        config = output / "publication.conf"
        write_config(config, runtime)
        options = ["-c", config, "-L", "ERROR"]
        images = Images(output) if duplicate is not None else None
        if images:
            row.update(owned_runtime=str(runtime), connections={})
        with Harness(output, env, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)
            listeners = {}
            for name, role in SERVICE_ROLES.items():
                endpoint = runtime / (name + ".sock")
                service = harness.start(name, [actors[role], *options])
                ready = b"READY datastore sqlite\n" if name == "datastore" else None
                harness.ready_owned_unix(service, endpoint, ready)
                listeners[name] = (service, endpoint)

            def command(name, *args):
                role, receiver = CONNECTION_ROLES[name]
                argv = [actors[role], *options, *args]
                environment = env | reference.environment if role == "c_reader" else env
                if not images:
                    return harness.command_logs(name, argv, env=environment)
                listener, endpoint = listeners[receiver]
                return observed_command(harness, name, argv, env=environment, listener=listener, endpoint=endpoint,
                                        duplicate=duplicate, observation=row["connections"])

            command("create-ego", "-C", EGO)
            shown = command("show-public-ego", "-d", "-e", EGO)
            key = public_ego(shown.stdout)
            command("publish-uri", *publisher_arguments())

            row["ublocks"] = {}
            for kind in CASES:
                block = output / f"{kind}.ublock"
                logs = command(f"read-{kind}", *reader_arguments(kind, key, block))
                expected = reader_stdout(kind)
                with logs.stdout.open("rb") as stream:
                    harness.check(f"{kind}-authenticated-c-metadata", stream.read(len(expected) + 1) == expected)
                row["ublocks"][kind] = artifact(block, output)

            for name, (service, endpoint) in reversed(listeners.items()):
                harness.finish(service, require_stop=True)
                harness.check(f"{name}-socket-removed", not os.path.lexists(endpoint))
            if images:
                verify_images(harness, participants, listeners, row["connections"], reference)
            harness.check("configuration-unchanged", harness.configurations_unchanged())


def run(args, report):
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    actors = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    rust_digests = bind_cargo(args, report, actors)
    duplicate = socket_duplication() if rust_digests is not None else None
    c_reader = build_fs_metadata_reader.build(reference, args.output / "c-reader")
    receipt = c_reader.with_name("build-result.json")
    report["c_reader_build"] = artifact(receipt, args.output)
    actors["c_reader"] = c_reader
    inputs = reference.bind(args.output, report, actors)
    with comparison_case(report["directions"], "Rust-to-C") as row:
        compare(args.output / "Rust-to-C", row, reference, actors, report["participants"], duplicate)
    inputs.verify()
    if rust_digests is not None:
        verify_digests(rust_digests)
    if artifact(receipt, args.output) != report["c_reader_build"]:
        raise ValueError("FS metadata reader build receipt changed during comparison")


def add_options(parser):
    for actor in ACTORS:
        parser.add_argument(f"--{actor}-build-log", type=Path,
                            help="single-target Cargo JSONL; provide all four to qualify live images and sockets")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, actors=ACTORS, add_options=add_options))
