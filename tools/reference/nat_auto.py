#!/usr/bin/env python3
"""Compare NAT-AUTO production clients and services on private Linux IPC."""

import configparser
import os
from pathlib import Path
import tempfile
from typing import NamedTuple

from build_api_probe import ApiProbe
from reference.build_targets import NAT_AUTO_LIBRARY
from reference.layout import UTIL_LIBRARY
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.inputs import client_service_comparison, verify_digests
from daemon_compare.processes import Harness, artifact, private_environment

SUCCESS = b"* NAT status: Operation Successful/NAT unknown, type 0"
RUNNER = Path(__file__).resolve()
C_PROBE = ApiProbe("nat_auto", "nat_auto_client", RUNNER.with_name("nat_auto_client.c"),
                   RUNNER, (NAT_AUTO_LIBRARY, UTIL_LIBRARY))


def local_transport(endpoint):
    return f"""UNIXPATH = {endpoint}
PORT = 0
HOSTNAME = 127.0.0.1
"""


def write_configs(service, client, runtime, endpoint, c_client):
    service.write_text(f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
[nat-auto]
{local_transport(endpoint)}BINDTO = 127.0.0.1
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""", encoding="utf-8")
    write_client_config(client, endpoint, c_client, "NO" if c_client else "YES")


def write_client_config(client, endpoint, c_client, upnp):
    transport = local_transport(endpoint)
    # The stock C client and public API select [nat] for NAT-AUTO.
    client_route = f"[nat-auto]\n{transport}[nat]\n" + (transport if c_client else "")
    # An explicit ARM configuration belongs to the user and must survive a NAT write.
    arm = "" if c_client else f"[arm]\nCONFIG = {client}\n"
    client.write_text(f"""{client_route}ENABLE_UPNP = {upnp}
ENABLE_IPSCAN = NO
USE_STUN = NO
[fixture]
sentinel = keep this value
{arm}""", encoding="utf-8")


def config_values(data):
    # The writer follows the official ordering and may emit empty sections.
    # Compare the fixture's semantic keys regardless of order or case.
    values = configparser.ConfigParser(interpolation=None, default_section=None, delimiters=("=",))
    try:
        values.read_string(data.decode("utf-8"))
    except configparser.Error as error:
        raise ValueError(f"invalid NAT configuration: {error}") from error
    return {(section.casefold(), key): value
            for section in values.sections() for key, value in values.items(section)}


class ConfigSnapshot(NamedTuple):
    contents: bytes
    inode: int
    timestamps: tuple[int, int]

    @classmethod
    def read(cls, path):
        metadata = path.stat()
        return cls(path.read_bytes(), metadata.st_ino, (metadata.st_mtime_ns, metadata.st_ctime_ns))


def c_api_proposal(harness, name, probe, config, expected):
    before = ConfigSnapshot.read(config)
    output = harness.command(name, [probe, "-c", config, "-L", "ERROR"])
    status, newline, serialized = output.partition(b"\n")
    harness.check(name + "-received-reply", bool(newline) and status == b"status=1 type=0")
    harness.check(name + "-proposal", config_values(serialized) == expected)
    harness.check(name + "-keeps-configuration", ConfigSnapshot.read(config) == before)


def rust_client_proposals(harness, options, config, configurations):
    initial = ConfigSnapshot.read(config)
    expected = config_values(initial.contents)
    expected["nat", "enable_upnp"] = "NO"

    def run(name, flags, values, messages):
        logs = harness.command_logs(name, [*options, *flags])
        harness.check(name + "-proposal", logs.stdout.read_bytes().splitlines() == values)
        diagnostics = [line for line in logs.stderr.read_bytes().splitlines() if line.startswith(b"* ")]
        harness.check(name + "-messages", diagnostics == [SUCCESS, *messages])

    proposal = [b"ENABLE_UPNP: NO"]
    heading = b"* Suggested configuration changes:"
    run("preview", ["--tcp", "--udp", "--section", "no-such-adapter"], proposal, [heading])
    harness.check("preview-keeps-configuration", ConfigSnapshot.read(config) == initial)

    write_line = b"* Wrote updated configuration to `" + os.fsencode(config) + b"'"
    run("publish", ["--write"], proposal, [heading, write_line])
    written = ConfigSnapshot.read(config)
    harness.check("only-enable-upnp-changed", config_values(written.contents) == expected)
    configurations["client_written"] = harness.retain_bytes("nat-auto-client-written.conf", written.contents)
    harness.configurations[str(config)] = configurations["client_written"]

    run("repeat", ["--write"], [], [])
    harness.check("repeat-keeps-configuration", ConfigSnapshot.read(config) == written)


def c_client_reply(harness, options, config, configurations, report):
    # Success is emitted only after the C client decodes the service's reply.
    # The client can exit successfully after an IPC failure or skip publication
    # after decoding a proposal. Verify the file independently of its output.
    observations = report["publication_observations"] = {}
    before = ConfigSnapshot.read(config)
    expected = config_values(before.contents)
    expected["nat", "enable_upnp"] = "YES"
    for name, flags in (("preview", ["--tcp", "--udp", "--section", "no-such-adapter"]),
                        ("publish", ["--write"])):
        logs = harness.command_logs(name, [*options, *flags])
        status = [line for line in logs.stderr.read_bytes().splitlines() if line.startswith(b"* NAT status: ")]
        harness.check(name + "-received-successful-unclassified-reply", status == [SUCCESS])
        after = ConfigSnapshot.read(config)
        display = logs.stdout.read_bytes().splitlines()
        row = observations[name] = {
            "proposal_printed": display == [b"ENABLE_UPNP: YES"],
            "configuration_changed": after.contents != before.contents,
            "configuration_replaced": after.inode != before.inode,
            "timestamps_changed": after.timestamps != before.timestamps,
        }
        touched = after != before
        if touched:
            artifact_name = "client_after_" + name
            configurations[artifact_name] = harness.retain_bytes(f"nat-auto-{artifact_name}.conf", after.contents)
            harness.configurations[str(config)] = configurations[artifact_name]
        harness.check(name + "-proposal-display", not display or row["proposal_printed"])
        if name == "preview":
            harness.check("preview-keeps-configuration", not touched)
        elif touched:
            row["publication"] = "invalid"
            harness.check("only-enable-upnp-changed", config_values(after.contents) == expected)
            row["publication"] = "published"
        else:
            row["publication"] = "not-published"


def case(output, report, pair, c_probe):
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="gn-na-", dir="/tmp") as temporary:
        runtime = Path(temporary)
        endpoint = runtime / "nat-auto.sock"
        env = private_environment(runtime, empty_path=True)
        service_config, client_config = output / "nat-auto-service.conf", runtime / "client.conf"
        write_configs(service_config, client_config, runtime, endpoint, pair.c_client)
        client_env, service_env = pair.environments(env)
        harness = Harness(output, client_env, report=report)
        configurations = {
            "service": artifact(service_config, output),
            "client_initial": harness.retain_bytes("nat-auto-client-initial.conf", client_config.read_bytes()),
        }
        harness.configurations = {str(service_config): configurations["service"],
                                  str(client_config): configurations["client_initial"]}
        report.update(client_route="explicit-nat-section" if pair.c_client else "nat-auto-section",
                      scope="api-proposals-and-cli-reply" if pair.c_client else "preview-and-publication",
                      configurations=configurations)
        with harness:
            idle = harness.command("no-proposal", [pair.client, "-c", client_config, "-L", "ERROR",
                                                   "--write", "unused"])
            harness.check("no-proposal-exits-without-service", idle == b""
                          and harness.configurations_unchanged())
            daemon = harness.start("nat-auto-service", [pair.service, "-c", service_config, "-L", "ERROR"],
                                   env=service_env)
            harness.ready_owned_unix(daemon, endpoint)
            options = [pair.client, "-c", client_config, "-L", "MESSAGE", "--auto"]
            if pair.c_client:
                c_api_proposal(harness, "c-api-change", c_probe, client_config, {("nat", "enable_upnp"): "YES"})
                satisfied = output / "client-upnp-enabled.conf"
                write_client_config(satisfied, endpoint, True, "YES")
                configurations["client_upnp_enabled"] = harness.record_configuration(satisfied)
                c_api_proposal(harness, "c-api-no-change", c_probe, satisfied, {})
                c_client_reply(harness, options, client_config, configurations, report)
            else:
                rust_client_proposals(harness, options, client_config, configurations)
            harness.finish(daemon, require_stop=True)
            harness.check("socket-removed", not os.path.lexists(endpoint))
            harness.check("service-configuration-unchanged",
                          artifact(service_config, output) == configurations["service"])


def run(args, report):
    with client_service_comparison(args, report, "nat_auto") as actors:
        for direction in DIRECTIONS:
            with comparison_case(report["directions"], direction) as observation:
                pair = actors.pair(direction)
                if not pair.c_client:
                    case(args.output / direction, observation, pair, None)
                    continue
                probe_output = args.output / "c-api"
                probe = C_PROBE.build(actors.reference, probe_output)
                receipt = probe_output / "build-result.json"
                files = {key: artifact(path, args.output) for key, path in (("caller", probe), ("build", receipt))}
                observation["c_api"] = files
                case(args.output / direction, observation, pair, probe)
                verify_digests({args.output / row["path"]: row["sha256"] for row in files.values()})


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "nat_auto", run))
