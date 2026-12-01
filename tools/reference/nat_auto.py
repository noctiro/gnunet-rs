#!/usr/bin/env python3
"""Compare the Rust NAT-AUTO CLI with the official C service on private Linux IPC."""

import argparse
import configparser
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile

from daemon_inputs import PinnedBuild
from statistics_daemons import Harness, artifact, private_command_environment, save

SUCCESS = b"NAT auto actual status=1 type=0; proposal does not prove connectivity"
PROPOSAL = b"suggested NAT ENABLE_UPNP=NO"


def write_configs(service, client, runtime, endpoint):
    transport = f"""[nat-auto]
UNIXPATH = {endpoint}
PORT = 0
HOSTNAME = 127.0.0.1
"""
    service.write_text(f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
{transport}BINDTO = 127.0.0.1
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""", encoding="utf-8")
    client.write_text(f"""{transport}[nat]
ENABLE_UPNP = YES
ENABLE_IPSCAN = NO
USE_STUN = NO
[fixture]
sentinel = keep this value
""", encoding="utf-8")


def config_values(config):
    # The writer follows the official ordering and may emit empty sections.
    # Compare the fixture's semantic keys regardless of order or case.
    values = configparser.ConfigParser(interpolation=None)
    with config.open(encoding="utf-8") as stream:
        values.read_file(stream)
    return {(section.casefold(), key): value
            for section in values.sections() for key, value in values.items(section)}


def run(args, report):
    reference = PinnedBuild.load(args.reference, "nat_auto")
    service = reference.executables["service"]
    client = args.rust_client.resolve(strict=True)
    inputs = reference.bind(args.output, report, {"rust_client": client, "c_service": service})
    with tempfile.TemporaryDirectory(prefix="gn-na-", dir="/tmp") as temporary:
        runtime = Path(temporary)
        endpoint = runtime / "nat-auto.sock"
        env = private_command_environment(runtime)
        service_config, client_config = args.output / "nat-auto-service.conf", runtime / "client.conf"
        write_configs(service_config, client_config, runtime, endpoint)
        initial = client_config.read_bytes()
        expected = config_values(client_config)
        expected["nat", "enable_upnp"] = "NO"
        harness = Harness(args.output, env)
        configurations = {"service": artifact(service_config, args.output),
                          "client_initial": harness.retain_bytes("nat-auto-client-initial.conf", initial)}
        harness.configurations = {str(service_config): configurations["service"],
                                  str(client_config): configurations["client_initial"]}
        report.update(commands=harness.commands, checks=harness.checks,
                      cleanup_errors=harness.cleanup_errors, configurations=configurations)
        try:
            daemon = harness.start("c-nat-auto", [service, "-c", service_config, "-L", "ERROR"],
                                   env={**env, **reference.environment})
            harness.ready_owned_unix(daemon, endpoint)
            options = [client, "-c", client_config, "-L", "ERROR", "--auto"]
            initial_stat = client_config.stat()
            preview = harness.command("preview", options)
            harness.check("preview-proposes-no", preview.splitlines() == [SUCCESS, PROPOSAL])
            harness.check("preview-keeps-configuration", client_config.read_bytes() == initial
                          and client_config.stat().st_ino == initial_stat.st_ino)

            publish = harness.command("publish", [*options, "--write"])
            write_line = f"configuration changes actually written to {client_config}".encode("utf-8")
            harness.check("publish-reports-actual-write", publish.splitlines() == [SUCCESS, PROPOSAL, write_line])
            harness.check("only-enable-upnp-changed", config_values(client_config) == expected)
            written = client_config.read_bytes()
            written_stat = client_config.stat()
            configurations["client_written"] = harness.retain_bytes("nat-auto-client-written.conf", written)
            harness.configurations[str(client_config)] = configurations["client_written"]

            repeat = harness.command("repeat", [*options, "--write"])
            harness.check("repeat-returns-empty-proposal", repeat.splitlines() == [SUCCESS])
            harness.check("repeat-keeps-configuration", client_config.read_bytes() == written
                          and client_config.stat().st_ino == written_stat.st_ino)
            harness.finish(daemon, require_stop=True)
            harness.check("socket-removed", not os.path.lexists(endpoint))
            harness.check("service-configuration-unchanged",
                          artifact(service_config, args.output) == configurations["service"])
        finally:
            harness.services.reverse()
            harness.cleanup()
        if harness.cleanup_errors:
            raise RuntimeError("NAT-AUTO process cleanup failed")
    inputs.verify()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-client", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        parser.error("requires Linux Unix socket peer credentials")

    def interrupted(_signum, _frame):
        raise InterruptedError("NAT-AUTO comparison interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    report = {"kind": "official-c-nat-auto-proposal", "schema": 1, "status": "failed", "direction": "Rust-to-C"}
    try:
        run(args, report)
        report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = f"{type(error).__name__}: {error}"
    finally:
        save(args.output / "result.json", report)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
