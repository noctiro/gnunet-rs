#!/usr/bin/env python3
"""Compare CORE application and monitor APIs over private Linux Unix sockets."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

import build_core_self_client
from reference.build_targets import CORE_LIBRARY
from reference.layout import UTIL_LIBRARY
from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.identity import create_peer_key, read_peer, write_peer_config
from daemon_compare.inputs import ReferenceBuild, source_revision, verify_digests
from daemon_compare.processes import Harness, artifact, private_environment
from linux_images import Images

ROOT = Path(__file__).resolve().parents[2]

PROBE_TIMEOUT = 15
RUST_TARGETS = {
    "rust_client": ("example", "native-core-probe", "adapters/core-client-std/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-core", "apps/gnunet-service-core/Cargo.toml"),
}


def bind_cargo(args, report, rust):
    sources = {role: getattr(args, role.removeprefix("rust_") + "_build_log") for role in RUST_TARGETS}
    return bind_build_logs(args.output, report, rust, RUST_TARGETS, sources)


def wait_checkpoint(owned, transcript, deadline):
    with owned["out_path"].open("rb") as stream:
        while True:
            if owned["process"].poll() is not None:
                raise ValueError("CORE probe exited before its capture checkpoint")
            observed = stream.read(len(transcript) + 1)
            if observed == transcript:
                return
            if not transcript.startswith(observed):
                raise ValueError("unexpected CORE probe checkpoint transcript")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CORE probe capture checkpoint deadline elapsed")
            time.sleep(min(.02, remaining))
            stream.seek(0)


def capture_client(harness, runtime, argv, expected, env):
    pipe = runtime / "client-gate"
    os.mkfifo(pipe, 0o600)
    reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
    try:
        writer = os.open(pipe, os.O_WRONLY | os.O_NONBLOCK)
    finally:
        os.close(reader)
    ready = b"READY " + expected + b"\n"
    complete = ready + b"SELF " + expected + b"\nSNAPSHOT_END\n"
    deadline = time.monotonic() + PROBE_TIMEOUT
    try:
        owned = harness.start("core-client", [*argv, pipe], env=env, one_shot=True)
        for transcript, phase, release in ((ready, "ready_images", b"S"),
                                           (complete, "pre_stop_images", b"Q")):
            wait_checkpoint(owned, transcript, deadline)
            harness.capture_images(owned, phase)
            if time.monotonic() >= deadline:
                raise TimeoutError("CORE probe image capture deadline elapsed")
            if os.write(writer, release) != 1:
                raise OSError("incomplete CORE checkpoint release")
    finally:
        os.close(writer)
    try:
        code = owned["process"].wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        owned["row"]["timed_out"] = True
        raise
    harness.close_logs(owned)
    harness.check("core-client-exit", code == 0, {"actual": code, "expected": 0})
    with owned["out_path"].open("rb") as stream:
        return stream.read(len(complete) + 1) == complete


def require_images(output, row, participants, reference, c_client):
    expected = {
        "statistics": "c_statistics",
        "pils": "c_pils",
        "core": "rust_service" if c_client else "c_service",
        "core-client": "c_client" if c_client else "rust_client",
    }
    roles = {command["name"]: command for command in row["commands"]}
    if len(roles) != len(row["commands"]) or roles.keys() != expected.keys() | {"pils-identity"}:
        raise ValueError("unexpected CORE capture process set")
    library_dir = Path(reference.receipt["prefix"]) / "lib"
    digests = {}
    for role, participant in expected.items():
        command = roles[role]
        ready, final = (command.get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        if "binary" not in ready or ready != final:
            reason = ready.get("unavailable") or final.get("unavailable") or "missing or changed mappings"
            raise ValueError(f"CORE {role} image capture incomplete: {reason}")
        actor = participants[participant]
        if command["argv"][0] != actor["path"] or ready["binary"]["sha256"] != actor["sha256"]:
            raise ValueError(f"CORE {role} mapped a different executable")
        official = set()
        for mapped in ready["mapped_files"][1:]:
            path = Path(mapped["mapped_path"])
            if path.name.startswith("libgnunet"):
                if (participant.startswith("rust_") or path.parent != library_dir
                        or reference.digests.get(path) != mapped["artifact"]["sha256"]):
                    raise ValueError(f"CORE {role} mapped an unbound GNUnet library: {path}")
                official.add(path.name.split(".so", 1)[0])
        if role == "core-client" and c_client and not {CORE_LIBRARY[1], UTIL_LIBRARY[1]} <= official:
            raise ValueError("CORE C probe did not map its official CORE and UTIL libraries")
        for path, digest in {**ready["loaded_files"], ready["binary"]["path"]: ready["binary"]["sha256"]}.items():
            if digests.setdefault(output / path, digest) != digest:
                raise ValueError(f"conflicting retained CORE image: {path}")
    verify_digests(digests)
    row["linux_image_capture"] = {
        "status": "matched", "matched": expected, "unobserved_one_shot": ["pils-identity"],
    }


def write_config(config, runtime, key):
    write_peer_config(config, runtime, key, ("statistics", "pils", "core", "transport"),
                      {"statistics": {"DATABASE": runtime / "statistics.db"}})


def compare_direction(output, row, reference, client, service, *, c_client, participants, images):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-core-", dir="/tmp") as temp:
        runtime = Path(temp)
        row["owned_runtime"] = str(runtime)
        private = private_environment(runtime)
        official = private | reference.environment
        key = runtime / "peer.key"
        master = create_peer_key(key)
        config = output / "core.conf"
        write_config(config, runtime, key)
        options = ["-c", config, "-L", "ERROR"]
        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)
            daemons = []

            def start(name, binary, env, ready_line=None):
                path = runtime / (name + ".sock")
                daemon = harness.start(name, [binary, *options], env=env)
                harness.ready_owned_unix(daemon, path, ready_line)
                daemons.append((daemon, path))

            start("statistics", reference.statistics["service"], official)
            start("pils", reference.executables["pils"], official)
            peer, hex_peer = read_peer(harness, reference.executables["identity"], options, env=official)
            row["pils_identity"] = peer.decode("ascii")
            start("core", service, private if c_client else official,
                  b"READY " + hex_peer + b"\n" if c_client else None)

            if c_client:
                expected, argv, env = peer, [client, *options, peer.decode("ascii")], official
            else:
                expected, argv, env = hex_peer, [client, "probe-interop", runtime / "core.sock",
                                                hex_peer.decode("ascii")], private
            if images is None:
                received = harness.command("core-client", argv, env=env)
                completed = received == b"SELF " + expected + b"\nSNAPSHOT_END\n"
            else:
                completed = capture_client(harness, runtime, argv, expected, env)
            harness.check("self-delivery-and-monitor-terminal", completed)
            for daemon, path in reversed(daemons):
                harness.finish(daemon, require_stop=True)
                harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(path))
            harness.check("transport-not-started", not os.path.lexists(runtime / "transport.sock"))
            harness.check("configuration-unchanged", harness.configurations_unchanged())
            harness.check("peer-key-unchanged", key.read_bytes() == master)
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    if not row["owned_runtime_removed"]:
        raise ValueError("CORE private runtime was not removed")
    if images is not None:
        require_images(images.output, row, participants, reference, c_client)


def run(args, report):
    revision = source_revision()
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    cargo_digests = bind_cargo(args, report, rust)
    reference = ReferenceBuild.load(args.reference, "core", expected_origin=args.expect_origin)
    probe_output = args.output / "c-client"
    c_client = build_core_self_client.build(reference, probe_output)
    receipt = probe_output / "build-result.json"
    report["c_client_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, {
        "c_client": c_client, "c_service": reference.executables["service"],
        "c_pils": reference.executables["pils"], "c_identity": reference.executables["identity"],
        "c_statistics": reference.statistics["service"],
    } | rust)
    if inputs.revision != revision:
        raise ValueError("CORE source revision changed during preflight")
    images = Images(args.output) if args.capture_linux_images else None
    for direction, client, service in (("C-to-Rust", c_client, rust["rust_service"]),
                                       ("Rust-to-C", rust["rust_client"], reference.executables["service"])):
        with comparison_case(report["directions"], direction) as row:
            compare_direction(args.output / direction, row, reference, client, service,
                              c_client=direction == "C-to-Rust", participants=report["participants"], images=images)
    inputs.verify()
    verify_digests(cargo_digests)
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("CORE C probe build receipt changed during comparison")


def add_options(parser):
    for role in RUST_TARGETS:
        name = role.removeprefix("rust_")
        parser.add_argument(f"--{name}-build-log", type=Path, required=True,
                            help=f"Cargo JSON output from the independent Rust {name} build")
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Require retained live mappings for the CORE client and three daemons")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "core", run, add_options=add_options))
