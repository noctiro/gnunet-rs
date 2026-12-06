#!/usr/bin/env python3
"""Compare the official C and Rust RESOLVER programs on private Linux IPC."""

import hashlib
import io
import ipaddress
import os
from dataclasses import dataclass
from functools import partial
from pathlib import Path
import re
import tempfile
from typing import Callable

import resolver_ptr

from build_reference import sha256 as digest
from daemon_compare import dns_fixture
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.inputs import client_service_comparison
from daemon_compare.linux_socket import hold_listener, observe_connection, socket_duplication
from daemon_compare.network import require_private_network
from daemon_compare.processes import Harness, artifact, private_environment
from linux_images import Images

HOSTS = Path("/etc/hosts")
FIXTURES = Path(__file__).resolve().parents[1] / "ci" / "reference"
HOSTS_LIMIT = 16 * 1024 * 1024
HOSTS_ALIASES_LIMIT = 1024
ADDRESS_TEXT_LIMIT = 45  # IPv6 with an embedded dotted-quad tail.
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
        if first is None or first.end() > ADDRESS_TEXT_LIMIT:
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
    if not newline or remainder or not 0 < len(line) <= ADDRESS_TEXT_LIMIT:
        return False
    try:
        return ipaddress.ip_address(line.decode("ascii")) == expected
    except ValueError:
        return False


def read_capture_fixture(path, expected):
    with path.open("rb") as stream:
        actual = stream.read(len(expected) + 1)
    if actual != expected:
        raise ValueError(f"Resolver capture requires the pinned {path.name} fixture")
    return actual


def retain_fixture(output, name, source, raw):
    fixture = output / name
    with fixture.open("xb") as stream:
        stream.write(raw)
    retained = artifact(fixture, output)
    return {"path": str(source), "sha256": retained["sha256"], "artifact": retained}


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


def check_rust_receipt(harness, daemon, requests, dns_queries):
    with daemon["out_path"].open("rb") as stream:
        output = stream.read(16_385)
    lines = [line for line in output.splitlines() if line.startswith(b"STOPPED Report {")]
    harness.check("rust-service-stopped-report", len(output) <= 16_384 and len(lines) == 1)
    counts = {name.decode("ascii"): int(value)
              for name, value in re.findall(rb"\b(requests|udp_sends|dns_results): ([0-9]+)\b", lines[0])}
    harness.check("rust-service-handled-ipc-requests", counts.get("requests") == requests, counts)
    if dns_queries:
        harness.check("rust-service-sent-and-processed-dns", counts.get("udp_sends", -1) >= dns_queries
                      and counts.get("dns_results", -1) >= requests, counts)
    else:
        harness.check("hosts-required-no-upstream-dns", counts.get("udp_sends") == counts.get("dns_results") == 0, counts)


@dataclass(frozen=True)
class ConnectionCapture:
    duplicate: Callable[[int, int], int]
    client_digest: str
    service_digest: str

    def command(self, harness, daemon, endpoint, name, argv, result, *, while_running=None):
        def observe(client, deadline):
            try:
                exchange = observe_connection(client, deadline, endpoint, daemon["process"].pid, self.duplicate,
                                              lambda: harness.images.capture(client, argv[0]))
                if (exchange["images_before"]["binary"]["sha256"] != self.client_digest
                        or exchange["images_before"] != exchange["images_after"]):
                    raise ValueError("live resolver client differs from its bound executable")
                result["original_connection"] = exchange
            finally:
                resume()
            if while_running is not None:
                while_running(client, deadline)

        with hold_listener(daemon["process"]) as resume:
            return harness.command_logs(name, argv, while_running=observe)

    def check_service(self, harness, daemon):
        ready, final = (daemon["row"].get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        harness.check("resolver-service-matching-ready-and-pre-stop-images",
                      ready.get("binary", {}).get("sha256") == self.service_digest and ready == final,
                      {"expected_digest": self.service_digest, "pid": daemon["process"].pid})


def case(output, report, pair, probe, hosts_digest, *, capture=None):
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="gn-resolver-", dir="/tmp") as temporary:
        runtime = Path(temporary)
        endpoint = runtime / "resolver.sock"
        env = private_environment(runtime)
        client_env, service_env = pair.environments(env)
        harness = Harness(output, client_env, Images(output) if capture else None, report=report)
        config = output / "resolver.conf"
        write_config(config, endpoint)
        report["configuration"] = harness.record_configuration(config)
        options = ["-c", config, "-L", "ERROR"]
        with harness:
            harness.check("hosts-input-unchanged-before-start", digest(HOSTS) == hosts_digest)
            daemon = harness.start("resolver-service", [pair.service, *options], env=service_env)
            harness.ready_owned_unix(daemon, endpoint, b"READY resolver\n" if pair.c_client else None)
            harness.check("hosts-input-unchanged-before-query", digest(HOSTS) == hosts_digest)
            command = [pair.client, *options]

            def unobserved(name, argv, _result, *, while_running=None):
                return harness.command_logs(name, argv, while_running=while_running)

            if capture is None:
                run_command = unobserved
            else:
                run_command = partial(capture.command, harness, daemon, endpoint)
            requests, dns_queries = probe(harness, report, command, run_command)
            harness.finish(daemon, require_stop=True)
            if capture is not None:
                capture.check_service(harness, daemon)
            if pair.c_client:
                check_rust_receipt(harness, daemon, requests, dns_queries)
            harness.check("socket-removed", not os.path.lexists(endpoint))
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
            harness.check("hosts-input-unchanged-after-stop", digest(HOSTS) == hosts_digest)


def run(args, report):
    directions = tuple(report["directions"])
    for direction, actor, flag in (("C-to-Rust", args.rust_service, "--rust-service"),
                                   ("Rust-to-C", args.rust_client, "--rust-client")):
        if direction in directions and actor is None:
            raise ValueError(f"{direction} requires {flag}")
        if direction not in directions and actor is not None:
            raise ValueError(f"{flag} requires selecting {direction}")
    if args.capture_reverse_connections and not args.private_dns:
        raise ValueError("--capture-reverse-connections requires --private-dns")
    captured = [name for name, enabled in (("forward-hosts", args.capture_forward_connections),
                                           ("reverse-ptr", args.capture_reverse_connections)) if enabled]
    duplicate = socket_duplication() if captured else None
    if duplicate is not None:
        report["captured_profiles"] = captured
        report["private_network"] = {"before": require_private_network()}
        raw = read_capture_fixture(HOSTS, (FIXTURES / "resolver.hosts").read_bytes())
        resolv = (FIXTURES / "resolver.resolv.conf").read_bytes()
        read_capture_fixture(dns_fixture.RESOLV, resolv)
    else:
        with HOSTS.open("rb") as stream:
            raw = stream.read(HOSTS_LIMIT + 1)
        if len(raw) > HOSTS_LIMIT:
            raise ValueError("hosts file exceeds the production Rust file budget")
    hosts_digest = hashlib.sha256(raw).hexdigest()
    report["hosts"] = {"path": str(HOSTS), "sha256": hosts_digest}

    def forward(harness, row, command, run_command):
        queries = host_queries(raw)
        results = row["queries"] = []
        for alias, address in queries:
            name = f"lookup-ipv{address.version}"
            result = {"alias": alias, "address": str(address), "command": name}
            results.append(result)
            argv = [*command, alias]
            logs = run_command(name, argv, result)
            with logs.stdout.open("rb") as stream:
                stdout = stream.read(ADDRESS_TEXT_LIMIT + 2)
            harness.check(name + "-answer", address_matches(stdout, address), {"alias": alias, "expected": str(address)})
        return len(queries), 0

    probes = {"forward-hosts": forward, "reverse-ptr": resolver_ptr.check_queries}
    profiles = captured or (list(probes) if args.private_dns else ["forward-hosts"])
    reverse = "reverse-ptr" in profiles
    if reverse:
        private_dns = report["private_dns"] = dns_fixture.require_private_dns()
        if captured:
            expected = {**report["private_network"]["before"], "nameserver": dns_fixture.NAMESERVER}
            if private_dns != expected:
                raise ValueError("private DNS namespace differs from the capture namespace")
    with client_service_comparison(args, report, "resolver") as actors:
        if duplicate is not None:
            report["hosts"] = retain_fixture(args.output, "hosts-fixture", HOSTS, raw)
            if args.capture_reverse_connections:
                report["resolv"] = retain_fixture(args.output, "resolv-fixture", dns_fixture.RESOLV, resolv)
        digests = {actor["path"]: actor["sha256"] for actor in report["participants"].values()}
        for direction in directions:
            pair = actors.pair(direction)
            capture = (ConnectionCapture(duplicate, digests[str(pair.client)], digests[str(pair.service)])
                       if duplicate is not None else None)
            with comparison_case(report["directions"], direction) as observation:
                rows = observation["profiles"] = {name: {"status": "pending"} for name in profiles}
                for name in profiles:
                    with comparison_case(rows, name) as row:
                        case(args.output / direction / name, row, pair, probes[name], hosts_digest, capture=capture)
                if any(row["status"] != "passed" for row in rows.values()):
                    raise ValueError("one or more resolver profiles failed")
    if reverse and dns_fixture.require_private_dns() != report["private_dns"]:
        raise ValueError("private DNS namespace changed during the comparison")
    if duplicate is not None:
        read_capture_fixture(HOSTS, raw)
        read_capture_fixture(dns_fixture.RESOLV, resolv)
        network = report["private_network"]
        network["after"] = require_private_network()
        if network["before"] != network["after"]:
            raise ValueError("private network namespace changed during Resolver capture")


def add_options(parser):
    parser.add_argument("--rust-client", type=Path, help="Rust participant for the Rust-to-C case")
    parser.add_argument("--rust-service", type=Path, help="Rust participant for the C-to-Rust case")
    parser.add_argument("--private-dns", action="store_true",
                        help="enable IPv4 and IPv6 PTR using with-private-network.sh resolver")
    parser.add_argument("--capture-forward-connections", action="store_true",
                        help="select forward-hosts capture (requires private loopback and Linux pidfd_getfd)")
    parser.add_argument("--capture-reverse-connections", action="store_true",
                        help="select reverse-PTR capture (requires --private-dns and Linux pidfd_getfd)")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "resolver", run, actors=(), add_options=add_options, select_cases=True))
