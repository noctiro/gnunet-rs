#!/usr/bin/env python3
"""Compare normal official C and Rust NAT registration on private Linux IPC."""

import os
from pathlib import Path
import tempfile

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.inputs import ROOT, client_service_comparison, verify_digests
from daemon_compare.nat_contract import (
    CHECKPOINTS, CONFIG, DIRECTIONS, FIXTURES, IDLE, IPV6_PROFILE, MONITOR, PROFILE,
    RUNTIME_PREFIX, RUST_TARGETS, SERVICES, SOCKET, case_directory, profile_fields,
)
from daemon_compare.processes import Harness, private_environment
from linux_images import Images


def case(output, report, pair, images, fixture):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary:
        runtime = Path(temporary)
        report.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        endpoint = runtime / SOCKET
        env = private_environment(runtime)
        client_env, service_env = pair.environments(env)
        harness = Harness(output, env, images, report=report)
        config = output / CONFIG
        with config.open("x", encoding="utf-8") as stream:
            stream.write(fixture.configuration(runtime))
        report["configuration"] = harness.record_configuration(config)

        def start_service(name):
            daemon = harness.start(name, [pair.service, *fixture.options(name, config)], env=service_env)
            harness.ready_owned_unix(daemon, endpoint)
            return daemon

        def stop_service(daemon):
            harness.finish(daemon, require_stop=True)
            harness.check(daemon["row"]["name"] + "-socket-removed", not os.path.lexists(endpoint))

        with harness:
            harness.check("starts-without-service-socket", not os.path.lexists(endpoint))
            idle = harness.command_logs(IDLE, [pair.client, *fixture.options(IDLE, config)], env=client_env)
            with idle.stdout.open("rb") as stream:
                harness.check("no-registration-exits-without-service",
                              stream.read(1) == b"" and not os.path.lexists(endpoint))
            daemon = start_service(SERVICES[0])
            # A terminal makes the official C CLI flush each callback line.
            monitor = harness.start(MONITOR, [pair.client, *fixture.options(MONITOR, config)], watch=True, env=client_env)
            added, withdrawn, readvertised = fixture.callbacks().items()
            harness.watch_line(monitor, *added)
            harness.capture_images(monitor, CHECKPOINTS[0])
            stop_service(daemon)
            harness.watch_line(monitor, *withdrawn)
            daemon = start_service(SERVICES[1])
            harness.watch_line(monitor, *readvertised)
            harness.finish(monitor, require_stop=True)
            # The PTY can translate each LF to CRLF. Read one byte past the
            # largest valid transcript so unexpected trailing output cannot pass.
            with monitor["out_path"].open("rb") as stream:
                transcript = stream.read(fixture.transcript_limit() + 1)
            harness.check("exact-callback-stdout", transcript.replace(b"\r\n", b"\n") == fixture.transcript())
            stop_service(daemon)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    harness.check("owned-runtime-removed", not os.path.lexists(runtime))


def run(args, report):
    profile = args.comparison_profile
    fixture = FIXTURES[profile]
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in logs.items() if path is not None}
    if supplied != (logs.keys() if args.capture_linux_images else set()):
        raise ValueError("NAT image capture and both Rust build logs must be supplied together")
    with client_service_comparison(args, report, PROFILE) as actors:
        report.update(run_directory=str(args.output), workspace=str(ROOT), **profile_fields(profile))
        digests = {}
        images = None
        if args.capture_linux_images:
            rust = {role: getattr(actors, role) for role in RUST_TARGETS}
            digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs)
            images = Images(args.output, with_argv=True)
        for direction, (client, service) in DIRECTIONS.items():
            with comparison_case(report["directions"], direction) as observation:
                observation["actors"] = {"client": client, "service": service}
                folder = args.output / case_directory(direction, profile=profile)
                case(folder, observation, actors.pair(direction), images, fixture)
        verify_digests(digests)


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path)
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="retain live image mappings for the monitor and both service epochs")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, add_options=add_options, alternate_profiles=(IPV6_PROFILE,)))
