#!/usr/bin/env python3
"""Compare official C and Rust NAT-TEST over direct IPv4 loopback on Linux."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile

from daemon_inputs import PinnedBuild
from statistics_daemons import Harness, artifact, save

SECTION = "nat-test-interop"
LOOPBACK = "127.0.0.1"


def write_config(path, runtime, port):
    data = f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
SUID_BINARY_PATH = {runtime / 'empty-bin'}
[{SECTION}]
PORT = {port}
HOLE_EXTERNAL = {LOOPBACK}:{port}
[nat-rust]
TEST_TIMEOUT = 10 s
"""
    for name, endpoint in (("nat", "nat.sock"),
                           ("nat-server", "test.sock"),
                           ("gnunet-nat-server", "test.sock")):
        data += f"""[{name}]
UNIXPATH = {runtime / endpoint}
PORT = 0
HOSTNAME = {LOOPBACK}
BINDTO = {LOOPBACK}
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
"""
        if name == "nat":
            data += """ENABLE_IPSCAN = NO
ENABLE_UPNP = NO
RETURN_LOCAL_ADDRESSES = YES
USE_STUN = NO
"""
    path.write_text(data, encoding="utf-8")


def isolated_environment(runtime):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GNUNET_", "XDG_", "LD_", "DYLD_", "LISTEN_"))}
    for key, name in (("HOME", "home"), ("GNUNET_BASE_CONFIG", "config"),
                      ("XDG_CONFIG_HOME", "xdg-config"), ("XDG_DATA_HOME", "xdg-data"),
                      ("XDG_CACHE_HOME", "xdg-cache"), ("XDG_RUNTIME_DIR", "xdg-run"),
                      ("PATH", "empty-bin")):
        folder = runtime / name
        folder.mkdir(mode=0o700)
        env[key] = str(folder)
    return {**env, "LC_ALL": "C"}


def challenge_received(stdout, c_client, protocol):
    lines = stdout.splitlines()
    if c_client:
        return lines == [b"NAT test result: Operation Successful"]
    if len(lines) != 1:
        return False
    return re.fullmatch(
        rb"NAT test received original challenge: target=[1-9][0-9]* transport="
        + protocol.title().encode("ascii")
        + rb" address=.+; unauthenticated network-path observation", lines[0]) is not None


def case(output, report, actors, c_environment, direction, protocol):
    output.mkdir()
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    c_client = direction == "C-to-Rust"
    client = actors["c_client" if c_client else "rust_client"]
    server = actors["rust_service" if c_client else "c_service"]
    with tempfile.TemporaryDirectory(prefix="gn-nt-", dir="/tmp") as temporary, \
            socket.socket(socket.AF_INET, kind) as reserved:
        runtime = Path(temporary)
        reserved.bind(("0.0.0.0", 0))
        port = reserved.getsockname()[1]
        env = isolated_environment(runtime)
        c_env = {**env, **c_environment}
        harness = Harness(output, c_env if c_client else env)
        report.update(protocol=protocol, target=f"{LOOPBACK}:{port}", commands=harness.commands,
                      checks=harness.checks, cleanup_errors=harness.cleanup_errors)
        config = output / "nat-test.conf"
        write_config(config, runtime, port)
        report["configuration"] = artifact(config, output)
        harness.configurations[str(config)] = report["configuration"]
        options = ["-c", config, "-L", "ERROR"]
        try:
            # The official C NAT daemon filters IPv4 loopback for wildcard
            # registrations. Use the same Rust registration setup in both directions.
            nat = harness.start("nat-registration", [actors["rust_nat"], *options], env=env)
            harness.ready_owned_unix(nat, runtime / "nat.sock")
            challenge = harness.start("nat-test-server", [server, *options], env=env if c_client else c_env)
            harness.ready_owned_unix(challenge, runtime / "test.sock")
            # The normal CLI must bind its own nonzero port. Keep the reservation
            # through setup and hand it back immediately before starting the CLI.
            reserved.close()
            stdout = harness.command("nat-test-client", [client, *options, "--section", SECTION, f"--{protocol}"])
            harness.check("challenge-received", challenge_received(stdout, c_client, protocol))
            harness.finish(challenge, require_stop=True)
            harness.finish(nat, require_stop=True)
            harness.check("test-socket-removed", not os.path.lexists(runtime / "test.sock"))
            harness.check("nat-socket-removed", not os.path.lexists(runtime / "nat.sock"))
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
        finally:
            harness.services.reverse()
            harness.cleanup()
        if harness.cleanup_errors:
            raise RuntimeError("NAT-TEST process cleanup failed")


def run(args, report):
    reference = PinnedBuild.load(args.reference, "nat_test")
    actors = {"c_client": reference.executables["client"], "c_service": reference.executables["service"],
              "rust_client": args.rust_client.resolve(strict=True), "rust_service": args.rust_service.resolve(strict=True),
              "rust_nat": args.rust_nat.resolve(strict=True)}
    inputs = reference.bind(args.output, report, actors)
    for protocol in ("udp", "tcp"):
        for direction in ("C-to-Rust", "Rust-to-C"):
            name = f"{direction}-{protocol}"
            observation = report["cases"][name] = {"status": "failed", "direction": direction}
            try:
                case(args.output / name, observation, actors, reference.environment, direction, protocol)
                observation["status"] = "passed"
            except InterruptedError:
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                observation["failure"] = f"{type(error).__name__}: {error}"
    inputs.verify()
    return all(row["status"] == "passed" for row in report["cases"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-client", "rust-service", "rust-nat", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        parser.error("requires Linux Unix socket peer credentials")

    def interrupted(_signum, _frame):
        raise InterruptedError("NAT-TEST comparison interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    report = {"kind": "official-c-nat-test-direct", "schema": 1, "status": "failed", "cases": {}}
    try:
        if run(args, report):
            report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = f"{type(error).__name__}: {error}"
    finally:
        save(args.output / "result.json", report)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
