#!/usr/bin/env python3
"""Compare PILS key operations, HELLO replay and restart over Unix IPC."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

from build_api_probe import ApiProbe
from reference.build_targets import PILS_LIBRARIES
from reference.layout import UTIL_LIBRARY
from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.identity import create_peer_key, read_peer, write_peer_config
from daemon_compare.inputs import ReferenceBuild, source_revision, verify_digests
from daemon_compare.pils_contract import CONFIG, DIRECTIONS, GATE, GATE_READY, OBSERVATIONS, PHASES, RUST_TARGETS
from daemon_compare.pils_contract import transcript
from daemon_compare.processes import Harness, artifact, private_environment
from daemon_compare.unix_credentials import NATIVE_UNIX_PEER_HOSTS
from linux_images import Images

RUNNER = Path(__file__).resolve()
PROBE = ApiProbe("pils", "pils-client", RUNNER.with_name("pils_client.c"), RUNNER, (*PILS_LIBRARIES, UTIL_LIBRARY))
ACTORS = ("rust-client", "rust-service", "rust-identity")
PROBE_TIMEOUT = 15


def await_checkpoint(process, path, expected, deadline):
    with path.open("rb") as stream:
        while True:
            prefix = stream.read(len(expected) + 1)
            if prefix == expected:
                return
            if not expected.startswith(prefix):
                raise ValueError("unexpected PILS checkpoint transcript")
            if process.poll() is not None:
                raise ValueError("PILS probe departed without its checkpoint")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("PILS probe checkpoint expired")
            time.sleep(min(remaining, .02))
            stream.seek(0)


def capture_probe(harness, name, argv, expected, runtime, env):
    gate = runtime / "capture-gate"
    os.mkfifo(gate, 0o600)
    fd = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
    try:
        end = time.monotonic() + PROBE_TIMEOUT
        owned = harness.start(name, argv, env=env | {GATE: str(gate)}, one_shot=True)
        process = owned["process"]
        for path, checkpoint, phase in zip(
            (owned["err_path"], owned["out_path"]), (GATE_READY, expected), PHASES, strict=True
        ):
            await_checkpoint(process, path, checkpoint, end)
            harness.capture_images(owned, phase)
            if time.monotonic() >= end or os.write(fd, b"G") != 1:
                raise TimeoutError("PILS probe image capture expired")
        try:
            code = process.wait(timeout=max(0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            owned["row"]["timed_out"] = True
            raise
        harness.close_logs(owned)
        harness.check(name + "-exit", code == 0, {"actual": code, "expected": 0})
        return owned["out_path"]
    finally:
        os.close(fd)
        gate.unlink()


def compare(output, row, reference, client, service, identity, *, c_client, images):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-pils-") as temp:
        runtime = Path(temp).resolve(strict=True)
        row["owned_runtime"] = str(runtime)
        private = private_environment(runtime)
        official = private | reference.environment
        key = runtime / "peer.key"
        master = create_peer_key(key)
        config = output / CONFIG
        write_peer_config(config, runtime, key, ("pils",))
        socket = runtime / "pils.sock"
        options = ["-c", config, "-L", "ERROR"]
        client_env, service_env = (official, private) if c_client else (private, official)
        with Harness(output, private, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)

            def start(name):
                daemon = harness.start(name, [service, *options], env=service_env)
                harness.ready_owned_unix(daemon, socket)
                return daemon

            def stop(daemon):
                harness.finish(daemon, require_stop=True)
                harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(socket))

            daemon = start("pils")
            peer, hex_peer = read_peer(harness, identity, options, env=client_env)
            row["peer"] = peer.decode("ascii")
            client_args = [client, *options, row["peer"]] if c_client else [client, socket, key]

            def observe(service_process, specification):
                name, mode, suffix = specification
                argv = [*client_args, *((mode,) if not c_client or mode != "reference" else ())]
                expected = transcript(peer if c_client else hex_peer, suffix)
                if images is None:
                    log = harness.command_logs(name, argv, env=client_env).stdout
                else:
                    log = capture_probe(harness, name, argv, expected, runtime, client_env)
                with log.open("rb") as stream:
                    harness.check(name + "-exact-result", stream.read(len(expected) + 1) == expected)
                harness.check(name + "-original-service-alive", service_process["process"].poll() is None)

            observe(daemon, OBSERVATIONS[0])
            observe(daemon, OBSERVATIONS[1])
            stop(daemon)
            daemon = start("pils-restarted")
            observe(daemon, OBSERVATIONS[2])
            stop(daemon)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
            harness.check("peer-key-unchanged", key.read_bytes() == master)
            if images is not None:
                for command in harness.commands:
                    if command["name"] == "pils-identity":
                        continue
                    before, after = (command.get(phase, {}) for phase in PHASES)
                    if "binary" not in before or before != after:
                        raise ValueError(f"unstable or unavailable PILS process images: {command['name']}")
    row["owned_runtime_removed"] = not os.path.lexists(runtime)
    if not row["owned_runtime_removed"]:
        raise ValueError("PILS private runtime was not removed")


def run(args, report):
    actors = {name.replace("-", "_"): getattr(args, name.replace("-", "_")).resolve(strict=True) for name in ACTORS}
    rust_logs = {role: getattr(args, role + "_build_log") for role in actors}
    supplied = all(path is not None for path in rust_logs.values())
    if args.capture_linux_images != supplied or not supplied and any(rust_logs.values()):
        raise ValueError("PILS image capture requires all three Rust build logs")
    images = Images(args.output) if supplied else None
    revision = source_revision()
    reference = ReferenceBuild.load(args.reference, "pils", expected_origin=args.expect_origin)
    output = args.output / "c-client"
    c_client = PROBE.build(reference, output)
    receipt = output / "build-result.json"
    report["c_client_build"] = artifact(receipt, args.output)
    cargo_digests = bind_build_logs(
        args.output, report, actors,
        {role: (kind, name, owner + "/Cargo.toml") for role, (kind, name, owner, _, _) in RUST_TARGETS.items()},
        rust_logs,
    ) if supplied else {}
    actors.update(c_client=c_client, c_service=reference.executables["service"], c_identity=reference.executables["identity"])
    inputs = reference.bind(args.output, report, actors)
    if inputs.revision != revision:
        raise ValueError("PILS checkout changed during preflight")
    for name, (service, client, identity) in DIRECTIONS.items():
        with comparison_case(report["directions"], name) as row:
            compare(args.output / name, row, reference, actors[client], actors[service], actors[identity],
                    c_client=client == "c_client", images=images)
    inputs.verify()
    verify_digests(cargo_digests)
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("PILS C probe build receipt changed during comparison")


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument(f"--rust-{role.removeprefix('rust_')}-build-log", type=Path)
    parser.add_argument("--capture-linux-images", action="store_true")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "pils", run, actors=ACTORS, add_options=add_options,
                                     credential_hosts=NATIVE_UNIX_PEER_HOSTS))
