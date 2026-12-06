#!/usr/bin/env python3
"""Compare official C and Rust NAT-TEST over direct IPv4 loopback on Linux."""

import os
from pathlib import Path
import socket
import subprocess
import tempfile

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import UpstreamBlocked, comparison_case, comparison_main
from daemon_compare.inputs import ROOT, client_service_comparison, verify_digests
from daemon_compare.nat_test_contract import (
    CLIENT, CONFIG, LOOPBACK, MAX_TRANSCRIPT_BYTES, NAT_CASES, NAT_EXIT_BLOCKER, PROFILE,
    REGISTRATION, RUNTIME_PREFIX, RUST_TARGETS, SECTION, SERVER, SUCCESS_LINE,
    affected_c_source, challenge_received, configuration, reaped_after_timeout,
)
from daemon_compare.network import require_private_network
from daemon_compare.processes import Harness, private_environment
from linux_images import Images


def verified_challenge(path):
    with path.open("rb") as stream:
        return challenge_received(stream.read(MAX_TRANSCRIPT_BYTES + 1))


def c_client_challenge(harness, report, argv, *, challenge_timeout=15, exit_timeout=3):
    # The C callback prints to stdout before asking the scheduler to shut down.
    # A terminal flushes that line even if the scheduler never returns.
    owned = harness.start(CLIENT, argv, watch=True, one_shot=True)
    outcome = report["client_outcome"] = {"challenge_callback": False, "natural_exit": None}
    harness.watch_line(owned, "challenge-received", SUCCESS_LINE, timeout=challenge_timeout)
    outcome["challenge_callback"] = True
    try:
        code = owned["process"].wait(timeout=exit_timeout)
    except subprocess.TimeoutExpired:
        outcome["natural_exit"] = "timeout"
        owned["row"]["timed_out"] = True
        harness.cleanup_owned(owned)
        harness.check(f"{CLIENT}-reaped", reaped_after_timeout(owned["row"]))
    else:
        outcome["natural_exit"] = code
        owned["row"]["timed_out"] = False
        harness.close_logs(owned)
        harness.check(f"{CLIENT}-exit", code == 0, {"actual": code, "expected": 0})
    harness.check("single-challenge-result", verified_challenge(owned["out_path"]))
    return outcome["natural_exit"] == "timeout"


def case(output, report, pair, registration, protocol, images=None):
    output.mkdir(mode=0o700)
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    with tempfile.TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary, \
            socket.socket(socket.AF_INET, kind) as reserved:
        runtime = Path(temporary)
        reserved.bind(("0.0.0.0", 0))
        port = reserved.getsockname()[1]
        env = private_environment(runtime, empty_path=True)
        client_env, service_env = pair.environments(env)
        # The C-client lifecycle is tracked separately from the reviewed Rust
        # client profile. Capture the two live daemons only for that profile.
        harness = Harness(output, client_env, None if pair.c_client else images, report=report)
        report.update(protocol=protocol, target=f"{LOOPBACK}:{port}",
                      owned_runtime=str(runtime), owned_uid=os.geteuid())
        config = output / CONFIG
        config.write_bytes(configuration(runtime, port))
        report["configuration"] = harness.record_configuration(config)
        options = ["-c", config, "-L", "ERROR"]
        exit_timed_out = False
        with harness:
            # The official C NAT daemon filters IPv4 loopback for wildcard
            # registrations. Use the same Rust registration setup in both directions.
            nat = harness.start(REGISTRATION, [registration, *options], env=env)
            harness.ready_owned_unix(nat, runtime / "nat.sock")
            challenge = harness.start(SERVER, [pair.service, *options], env=service_env)
            harness.ready_owned_unix(challenge, runtime / "test.sock")
            # The normal CLI must bind its own nonzero port. Keep the reservation
            # through setup and hand it back immediately before starting the CLI.
            reserved.close()
            argv = [pair.client, "-c", config, "-L", "INFO" if pair.c_client else "ERROR",
                    "--section", SECTION, f"--{protocol}"]
            if pair.c_client:
                exit_timed_out = c_client_challenge(harness, report, argv)
            else:
                logs = harness.command_logs(CLIENT, argv)
                harness.check("challenge-received", verified_challenge(logs.stdout))
            harness.finish(challenge, require_stop=True)
            harness.finish(nat, require_stop=True)
            harness.check("test-socket-removed", not os.path.lexists(runtime / "test.sock"))
            harness.check("nat-socket-removed", not os.path.lexists(runtime / "nat.sock"))
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    harness.check("owned-runtime-removed", not os.path.lexists(runtime))
    return exit_timed_out


def run(args, report):
    # Both normal clients bind a wildcard listener, including for a loopback target.
    report["network"] = require_private_network()
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in logs.items() if path is not None}
    if supplied != (logs.keys() if args.capture_linux_images else set()):
        raise ValueError("NAT-TEST image capture and all Rust build logs must be supplied together")
    registration = args.rust_nat.resolve(strict=True)
    with client_service_comparison(args, report, PROFILE, rust_nat=registration) as actors:
        report.update(run_directory=str(args.output), workspace=str(ROOT))
        digests = {}
        images = None
        if args.capture_linux_images:
            rust = {"rust_client": actors.rust_client, "rust_service": actors.rust_service,
                    "rust_nat": registration}
            digests = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs)
            images = Images(args.output, with_argv=True)
        for name, (direction, protocol) in NAT_CASES.items():
            with comparison_case(report["cases"], name, direction=direction) as observation:
                if case(args.output / name, observation, actors.pair(direction), registration, protocol, images):
                    if affected_c_source(actors.reference.receipt["kind"], actors.reference.upstream):
                        raise UpstreamBlocked(NAT_EXIT_BLOCKER)
                    raise ValueError("C client reported the challenge but did not exit after its callback")
        verify_digests(digests)


def add_options(parser):
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path)
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="retain the live registration and challenge service images for release evidence")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run,
                                     actors=("rust-client", "rust-service", "rust-nat"), add_options=add_options))
