#!/usr/bin/env python3
"""Compare the official C and Rust RESOLVER programs on private Linux IPC."""

import argparse
import hashlib
import io
import ipaddress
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
from statistics_daemons import DIRECTIONS, Harness, artifact, digest, save

HOSTS = Path("/etc/hosts")
HOSTS_LIMIT = 16 * 1024 * 1024
HOSTS_ALIASES_LIMIT = 1024
ALIAS = re.compile(rb"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
HOST_TOKEN = re.compile(rb"[^ \t]+")
FAST_ALIASES = {"localhost", "ip6-localnet"}


def host_queries(raw):
    """Use only complete literal records that bypass neither production daemon."""
    entries = {}
    count = 0
    # Both service parsers stop at NUL, require LF, use the last '#' for
    # comments and retain case. The last entry wins for an exact alias.
    for line in io.BytesIO(raw):
        if not line.endswith(b"\n") or b"\0" in line:
            break
        line = line[:-1].rsplit(b"#", 1)[0].lstrip()
        fields = HOST_TOKEN.finditer(line)
        first = next(fields, None)
        if first is None or first.end() > 45:
            continue
        try:
            address = ipaddress.ip_address(first[0].decode("ascii"))
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
            continue
        for field in fields:
            count += 1
            if count > HOSTS_ALIASES_LIMIT:
                raise ValueError("hosts file exceeds the production Rust alias capacity")
            if ALIAS.fullmatch(line, field.start(), field.end()):
                entries[field[0].decode("ascii")] = address
    candidates = {}
    for alias, address in entries.items():
        if alias.lower() in FAST_ALIASES:
            continue
        try:
            ipaddress.ip_address(alias)
        except ValueError:
            # Prefer loopback literals but never connect to the actual answer.
            rank = (not address.is_loopback, alias)
            if address.version not in candidates or rank < candidates[address.version][0]:
                candidates[address.version] = (rank, alias, address)
    if candidates.keys() != {4, 6}:
        raise ValueError("/etc/hosts must supply distinct non-fast-path IPv4 and IPv6 aliases")
    return tuple((candidates[version][1], candidates[version][2]) for version in (4, 6))


def address_matches(stdout, expected):
    line, newline, remainder = stdout.partition(b"\n")
    if not newline or remainder or not 0 < len(line) <= 45:
        return False
    try:
        return ipaddress.ip_address(line.decode("ascii")) == expected
    except ValueError:
        return False


def isolated_environment(runtime):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GNUNET_", "XDG_", "LD_", "DYLD_", "LISTEN_"))}
    for key, name in (("HOME", "home"), ("GNUNET_BASE_CONFIG", "config"),
                      ("XDG_CONFIG_HOME", "xdg-config"), ("XDG_DATA_HOME", "xdg-data"),
                      ("XDG_CACHE_HOME", "xdg-cache"), ("XDG_RUNTIME_DIR", "xdg-run")):
        folder = runtime / name
        folder.mkdir(mode=0o700)
        env[key] = str(folder)
    return {**env, "LC_ALL": "C"}


def write_config(path, endpoint):
    runtime = endpoint.parent
    path.write_text(f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
[resolver]
UNIXPATH = {endpoint}
PORT = 0
HOSTNAME = 127.0.0.1
BINDTO = 127.0.0.1
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""", encoding="utf-8")


def check_rust_receipt(harness, daemon, expected_requests):
    with daemon["out_path"].open("rb") as stream:
        output = stream.read(16_385)
    lines = [line for line in output.splitlines() if line.startswith(b"STOPPED Report {")]
    harness.check("rust-service-stopped-report", len(output) <= 16_384 and len(lines) == 1)
    counts = {name.decode("ascii"): int(value)
              for name, value in re.findall(rb"\b(requests|udp_sends): ([0-9]+)\b", lines[0])}
    harness.check("rust-service-handled-hosts-over-ipc", counts == {"requests": expected_requests, "udp_sends": 0}, counts)


def case(output, report, actors, c_environment, direction, queries, hosts_digest):
    output.mkdir()
    c_client = direction == "C-to-Rust"
    client = actors["c_client" if c_client else "rust_client"]
    service = actors["rust_service" if c_client else "c_service"]
    with tempfile.TemporaryDirectory(prefix="gn-resolver-", dir="/tmp") as temporary:
        runtime = Path(temporary)
        endpoint = runtime / "resolver.sock"
        env = isolated_environment(runtime)
        c_env = {**env, **c_environment}
        harness = Harness(output, c_env if c_client else env)
        report.update(commands=harness.commands, checks=harness.checks, cleanup_errors=harness.cleanup_errors)
        config = output / "resolver.conf"
        write_config(config, endpoint)
        report["configuration"] = artifact(config, output)
        harness.configurations[str(config)] = report["configuration"]
        options = ["-c", config, "-L", "ERROR"]
        try:
            harness.check("hosts-input-unchanged-before-start", digest(HOSTS) == hosts_digest)
            daemon = harness.start("resolver-service", [service, *options], env=env if c_client else c_env)
            harness.ready_owned_unix(daemon, endpoint, b"READY resolver\n" if c_client else None)
            harness.check("hosts-input-unchanged-before-query", digest(HOSTS) == hosts_digest)
            for alias, address in queries:
                name = f"lookup-ipv{address.version}"
                stdout = harness.command(name, [client, *options, alias])
                harness.check(name + "-answer", address_matches(stdout, address),
                              {"alias": alias, "expected_address": str(address)})
            harness.finish(daemon, require_stop=True)
            if c_client:
                check_rust_receipt(harness, daemon, len(queries))
            harness.check("socket-removed", not os.path.lexists(endpoint))
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
            harness.check("hosts-input-unchanged-after-stop", digest(HOSTS) == hosts_digest)
        finally:
            harness.services.reverse()
            harness.cleanup()
        if harness.cleanup_errors:
            raise RuntimeError("RESOLVER process cleanup failed")


def run(args, report):
    reference = PinnedBuild.load(args.reference, "resolver")
    actors = {"c_client": reference.executables["client"], "c_service": reference.executables["service"],
              "rust_client": args.rust_client.resolve(strict=True), "rust_service": args.rust_service.resolve(strict=True)}
    inputs = reference.bind(args.output, report, actors)
    with HOSTS.open("rb") as stream:
        raw = stream.read(HOSTS_LIMIT + 1)
    if len(raw) > HOSTS_LIMIT:
        raise ValueError("hosts file exceeds the production Rust file budget")
    hosts_digest = hashlib.sha256(raw).hexdigest()
    queries = host_queries(raw)
    report["hosts"] = {"path": str(HOSTS), "sha256": hosts_digest,
                       "queries": [{"alias": alias, "address": str(address)} for alias, address in queries]}
    for direction in DIRECTIONS:
        observation = report["directions"][direction] = {"status": "failed"}
        try:
            case(args.output / direction, observation, actors, reference.environment, direction, queries, hosts_digest)
            observation["status"] = "passed"
        except InterruptedError:
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            observation["failure"] = f"{type(error).__name__}: {error}"
    inputs.verify()
    return all(row["status"] == "passed" for row in report["directions"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-client", "rust-service", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        parser.error("requires Linux Unix socket peer credentials")

    def interrupted(_signum, _frame):
        raise InterruptedError("RESOLVER comparison interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    report = {"kind": "official-c-resolver-hosts", "schema": 1, "status": "failed", "directions": {}}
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
