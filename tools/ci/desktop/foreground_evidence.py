"""Check the original foreground node and packaged client observations."""

import base64
from dataclasses import dataclass
import ipaddress
import json
import re
from urllib.parse import unquote

import elf_runtime
from foreground_log import bounded_lines, observations, string_list
import fs_publish_evidence
import fs_tree_evidence
from package_layout import ELF_RUNTIME_SYSTEMS
import resolver_evidence
import windows_runtime


CONSOLE = "foreground.log"
PUBLICATION = "auto-share.log"
PUBLICATION_OBSERVATION = "PUBLICATION_OBSERVATION "
MISSING_CATALOG_DIAGNOSTIC = "marked auto-share root lost canonical image"
ARM = "arm-clients.log"
ARM_PEER_PHASES = ("start", "restart")
ARM_PEER_LOGS = {phase: f"arm-peer-{phase}.log" for phase in ARM_PEER_PHASES}
ARM_OPTIONS = ("-T", "20 s")
ARM_LIST_OPTIONS = (*ARM_OPTIONS, "-q", "-I", "-a")
STATISTICS_STATE = {state: f"statistics (binary='gnunet-service-statistics', status={state})"
                    for state in ("stopped", "started")}
ARM_PEER_COMMANDS = {
    "pils": ("gnunet-pils", "--once"),
    "transport": ("gnunet-transport", "-a"),
    "cadet": ("gnunet-cadet", "--peers"),
    "hello": ("gnunet-hello", "--export-hello"),
    "statistics": ("gnunet-statistics", "-s", "zonemaster", "-n", "Workers running", "-q"),
    "arm": ("gnunet-arm", *ARM_LIST_OPTIONS),
}
ARM_PEER_OBSERVATION = "ARM_PEER_OBSERVATION "
ARM_PEER_SERVICES = {
    "cadet": "gnunet-service-cadet",
    "communicator-tcp": "gnunet-communicator-tcp",
    "communicator-udp": "gnunet-communicator-udp",
    "pils": "gnunet-service-pils",
    "topology": "gnunet-daemon-topology",
    "transport": "gnunet-service-transport",
    "zonemaster": "gnunet-service-zonemaster",
}


def socket_host(ip):
    return f"[{ip}]" if ip.version == 6 else str(ip)


def socket_label(ip, port):
    return f"{socket_host(ip)}:{port}"


TCP_UDP = ("tcp", "udp")
QUIC_HTTP3 = ("quic", "http3")
PEER_PROTOCOLS = (*TCP_UDP, *QUIC_HTTP3)
LOOPBACKS = (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1"))


@dataclass(frozen=True)
class NodeProfile:
    loopback: ipaddress.IPv4Address | ipaddress.IPv6Address
    protocols: tuple[str, ...]

    @property
    def name(self):
        return f"ipv{self.loopback.version}-{'-'.join(self.protocols)}"

    def arguments(self):
        address = socket_label(self.loopback, 0)
        options = []
        if "tcp" in self.protocols:
            options.extend(("--tcp-bind", address))
        if "udp" in self.protocols:
            options.extend((f"--udp{self.loopback.version}-bind", address))
        return tuple(options)

    def configuration(self, base):
        address = socket_label(self.loopback, 0)
        return base + "".join(f"\n[communicator-{protocol}]\nBINDTO = {address}\n"
                              for protocol in QUIC_HTTP3 if protocol in self.protocols)

    def artifact(self, phase, suffix):
        return f"{self.name}-{phase}.{suffix}"


NODE_PROFILES = tuple(NodeProfile(loopback, protocols)
                      for protocols in (TCP_UDP, QUIC_HTTP3) for loopback in LOOPBACKS)
NODE_PHASES = ("start", "restart")
NODE_OUTPUT_LIMIT = 256
NODE_HELLO_LIMIT = 8 * 1024
NODE_OBSERVATIONS = {profile.artifact(phase, suffix) for profile in NODE_PROFILES for phase in NODE_PHASES
                     for suffix in ("stdout", "hello")}
OBSERVATIONS = frozenset({CONSOLE, resolver_evidence.LOG, PUBLICATION, ARM, fs_publish_evidence.LOG, fs_tree_evidence.LOG,
                          "gns-defaults.log", *ARM_PEER_LOGS.values(), *NODE_OBSERVATIONS})
LOGS = OBSERVATIONS | {"arm-start.log", "arm-restart.log"} | {
    profile.artifact(phase, "stderr") for profile in NODE_PROFILES for phase in NODE_PHASES}
READY = re.compile(rb"READY ([0-9a-f]{64}) (.+)")
SHA256 = re.compile(r"[0-9a-f]{64}")
GNUNET_BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
BASE32 = f"[{GNUNET_BASE32}]"
GNUNET_BASE32_TO_RFC4648 = str.maketrans(GNUNET_BASE32, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
ARM_PEER_ID = re.compile(BASE32 + r"{52}")
HELLO_URL = re.compile(rf"gnunet://hello/({BASE32}{{52}})/{BASE32}{{103}}/[0-9]{{1,20}}(?:\?([^\s]+))?")
LOOPBACK_HOSTS = {socket_host(ip): ip for ip in LOOPBACKS}
ARM_TRACE_LIMIT = 256 * 1024
ARM_PEER_LOG_LIMIT = 1024 * 1024
ARM_COMMAND_OUTPUT_LIMIT = 8 * 1024


@dataclass(frozen=True)
class NodeReady:
    peer: str
    endpoints: frozenset[tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, int]]


def loopback_endpoint(endpoint):
    host, _, port = endpoint.rpartition(":")
    if host not in LOOPBACK_HOSTS or not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise ValueError(f"not a bound loopback endpoint: {endpoint!r}")
    return LOOPBACK_HOSTS[host], int(port)


def node_ready(line, profile):
    ready = READY.fullmatch(line)
    if ready is None or ready[1] == b"0" * 64:
        raise ValueError(f"invalid node readiness: {line!r}")
    reported = {}
    for field in ready[2].decode("ascii").split(" "):
        protocol, separator, address = field.partition("=")
        if not separator or protocol in reported:
            raise ValueError(f"invalid node readiness field: {field!r}")
        reported[protocol] = address
    # The node always reports TCP and UDP, using "none" for a disabled bind.
    if reported.keys() != set(TCP_UDP).union(profile.protocols):
        raise ValueError(f"node readiness does not report the {profile.name} profile")
    endpoints = set()
    for protocol, address in reported.items():
        if protocol not in profile.protocols:
            if address != "none":
                raise ValueError(f"unexpected {protocol} bind in the {profile.name} profile")
            continue
        ip, port = loopback_endpoint(address)
        if ip != profile.loopback:
            raise ValueError(f"node readiness does not bind the configured {profile.name} loopback")
        endpoints.add((protocol, ip, port))
    return NodeReady(ready[1].decode("ascii"), frozenset(endpoints))


def node_hello_line(raw):
    url, newline, trailing = raw.partition(b"\n")
    url = url.removesuffix(b"\r")
    if len(raw) > NODE_HELLO_LIMIT or not newline or trailing or not url or b"\r" in url:
        raise ValueError("gnunet-hello did not export one bounded URL line")
    return url.decode("ascii")


def hello_endpoints(query, protocols):
    for field in query.split("&") if query else ():
        protocol, separator, endpoint = field.partition("=")
        if not separator or protocol not in protocols:
            raise ValueError(f"unexpected communicator announcement: {field!r}")
        yield protocol, *loopback_endpoint(unquote(endpoint, errors="strict"))


def matches_node_hello(url, ready):
    match = HELLO_URL.fullmatch(url)
    if match is None:
        raise ValueError("invalid node HELLO URL")
    # Reuse the standard decoder after mapping GNUnet's alphabet; roundtrip to reject nonzero pad bits.
    encoded = (match[1].translate(GNUNET_BASE32_TO_RFC4648) + "====").encode("ascii")
    peer = base64.b32decode(encoded)
    if base64.b32encode(peer) != encoded or peer.hex() != ready.peer:
        raise ValueError("node HELLO does not name the READY peer")
    endpoints = tuple(hello_endpoints(match[2], PEER_PROTOCOLS))
    advertised = frozenset(endpoints)
    if len(advertised) != len(endpoints):
        raise ValueError("duplicate node HELLO endpoint")
    return advertised == ready.endpoints


def nodes(directory):
    result = {}
    peers = set()
    for profile in NODE_PROFILES:
        peer = None
        endpoints = {}
        for phase in NODE_PHASES:
            path = directory / profile.artifact(phase, "stdout")
            lines = bounded_lines(path, NODE_OUTPUT_LIMIT)
            if len(lines) != 2 or lines[1] != b"STOPPED":
                raise ValueError(f"{path}: expected node readiness and clean retirement")
            ready = node_ready(lines[0], profile)
            if peer is not None and ready.peer != peer:
                raise ValueError(f"{path}: foreground restart changed the peer identity")
            peer = ready.peer
            hello_path = directory / profile.artifact(phase, "hello")
            with hello_path.open("rb") as stream:
                hello = node_hello_line(stream.read(NODE_HELLO_LIMIT + 1))
            if not matches_node_hello(hello, ready):
                raise ValueError(f"{hello_path}: node HELLO does not match the bound {profile.name} endpoints")
            endpoints[phase] = {protocol: socket_label(ip, port) for protocol, ip, port in sorted(ready.endpoints)}
        if peer in peers:
            raise ValueError(f"{directory}: independent foreground profiles reused the same peer identity")
        peers.add(peer)
        result[profile.name] = {"peer_identity": peer, "endpoints": endpoints}
    return result


def arm(path):
    rows = observations(path, ARM_TRACE_LIMIT, b"ARM_OBSERVATION ")
    if len(rows) != 2:
        raise ValueError(f"{path}: expected ARM start and restart observations")
    initial, restart = rows
    value = initial.get("persistent_set")
    if (initial.get("before_set") != [] or value != "42"
            or "before_set" in restart or "persistent_set" in restart):
        raise ValueError(f"{path}: expected one persistent STATISTICS SET before restart")
    if ("database_before" not in initial or initial["database_before"] is not None
            or initial.get("database_after") != restart.get("database_before")):
        raise ValueError(f"{path}: restart did not begin with the original STATISTICS database snapshot")
    for phase, row in zip(("start", "restart"), rows, strict=True):
        if (row.get("phase") != phase or row.get("before_trigger") != STATISTICS_STATE["stopped"]
                or row.get("after_trigger") != STATISTICS_STATE["started"]
                or type(row.get("manager_exit")) is not int or row["manager_exit"] != 0
                or row.get("remaining_ipc") != [] or row.get("statistics") != value):
            raise ValueError(f"{path}: missing activation, persisted value or clean ARM stop at {phase}")
        digest = row.get("database_after")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ValueError(f"{path}: no persisted STATISTICS database after {phase}")
    delegation = initial.get("gns_uri")
    if not isinstance(delegation, dict) or "gns_uri" in restart:
        raise ValueError(f"{path}: expected a packaged GNS URI import before restart")
    key, imported = delegation.get("key"), delegation.get("imported")
    if (not isinstance(key, str) or not re.fullmatch(r"[0-9A-Z]{58}", key)
            or delegation.get("before") != [] or not string_list(imported) or len(imported) != 2
            or imported[0] != "package-check.package-zone:"):
        raise ValueError(f"{path}: GNS URI import did not add one record to an empty zone")
    record = imported[1].split()
    if len(record) != 4 or record[0] != "EDKEY" or record[-1] != key:
        raise ValueError(f"{path}: NAMESTORE did not return the imported GNS delegation")
    if (type(delegation.get("invalid_exit")) is not int or delegation["invalid_exit"] != 1
            or delegation.get("after_invalid") != imported):
        raise ValueError(f"{path}: malformed GNS URI was not rejected with the zone unchanged")
    return {"statistics_after_restart": int(value), "gns_uri_delegation": record[0]}


def arm_hello(url, peer):
    """Read loopback address labels from the archived gnunet-hello output."""
    match = HELLO_URL.fullmatch(url) if isinstance(url, str) else None
    if not match or match[1] != peer:
        raise ValueError("PILS HELLO does not name the observed peer")
    advertised = {(protocol, ip) for protocol, ip, _ in hello_endpoints(match[2], TCP_UDP)}
    return {(protocol, ipaddress.IPv4Address("127.0.0.1")) for protocol in TCP_UDP} <= advertised


def arm_peer_identity(rows):
    if len(rows) == 1 and ARM_PEER_ID.fullmatch(rows[0]) and rows[0] != "0" * 52:
        return rows[0]
    return None


def arm_workers_ready(rows):
    return len(rows) == 1 and rows[0].strip() == "1"


def topology_readiness(lines):
    return sum(line.startswith(b"READY topology address-coverage=") for line in lines)


def arm_started(rows):
    # ARM can repeat stopping or unknown rows; qualify only the required services.
    return all(
        [row for row in rows if row.startswith(f"{name} (binary=")]
        == [f"{name} (binary='{binary}', status=started)"]
        for name, binary in ARM_PEER_SERVICES.items()
    )


def arm_command_output(rows):
    if (not isinstance(rows, list)
            or not all(isinstance(row, str) and (not row or row.splitlines() == [row]) for row in rows)
            or len(json.dumps(rows)) > ARM_COMMAND_OUTPUT_LIMIT):
        raise ValueError("invalid or oversized command output")
    return rows


def arm_peers(directory):
    rows = iter(observations(directory / ARM, ARM_TRACE_LIMIT, ARM_PEER_OBSERVATION.encode("ascii")))
    peer = None
    for phase in ARM_PEER_PHASES:
        results = {}
        for step, command in ARM_PEER_COMMANDS.items():
            row = next(rows, {})
            if (row.get("kind") != "managed-command" or row.get("phase") != phase
                    or row.get("command") != list(command) or type(row.get("exit")) is not int or row["exit"] != 0):
                raise ValueError(f"{directory}: invalid {phase} {command[0]} command observation")
            results[step] = arm_command_output(row.get("output"))
        observed_peer = arm_peer_identity(results["pils"])
        if observed_peer is None:
            raise ValueError(f"{directory}: invalid default ARM peer identity at {phase}")
        if peer is not None and observed_peer != peer:
            raise ValueError(f"{directory}: default ARM restart changed peer identity")
        peer = observed_peer
        hello = results["hello"]
        if len(hello) != 1 or not arm_hello(hello[0], peer):
            raise ValueError(f"{directory}: default ARM HELLO lacks TCP or UDP on loopback at {phase}")
        if not arm_started(results["arm"]):
            raise ValueError(f"{directory}: default ARM services were not all running at {phase}")
        if (not arm_workers_ready(results["statistics"])
                or topology_readiness(bounded_lines(directory / ARM_PEER_LOGS[phase], ARM_PEER_LOG_LIMIT)) != 1):
            raise ValueError(f"{directory}: default ARM services did not report readiness at {phase}")
        row = next(rows, {})
        if (row.get("kind") != "managed-phase" or row.get("phase") != phase
                or type(row.get("manager_exit")) is not int or row["manager_exit"] != 0
                or row.get("remaining_ipc") != []):
            raise ValueError(f"{directory}: default ARM did not retire cleanly at {phase}")
    if next(rows, None) is not None:
        raise ValueError(f"{directory}: expected default ARM start and restart observations")
    return {"managed_peer_identity": peer, "immediate_services": sorted(ARM_PEER_SERVICES)}


def publication(path):
    rows = observations(path, 64 * 1024, PUBLICATION_OBSERVATION.encode("ascii"))
    if len(rows) != 7:
        raise ValueError(f"{path}: expected both publication cycles, recovery and missing catalog refusal")
    initialized, start, retired, recovered, restart, missing, external = rows
    if (initialized != {"catalog": "initialized"}
            or retired != {"phase": "storage-retired", "remaining_ipc": []}
            or external != {"catalog": "external", "remaining_ipc": [], "source_state": []}):
        raise ValueError(f"{path}: missing external catalog initialization or retirement")
    for (phase, filename), row in zip((("auto-share-start", "first.txt"),
                                       ("auto-share-restart", "second.txt")), (start, restart), strict=True):
        uri, digest = row.get("uri"), row.get("source_sha256")
        if (row.get("phase") != phase or row.get("file") != filename or not isinstance(uri, str)
                or not uri.startswith("gnunet://fs/chk/") or uri == "gnunet://fs/chk/"
                or not isinstance(digest, str) or not SHA256.fullmatch(digest)
                or row.get("download_sha256") != digest):
            raise ValueError(f"{path}: {phase} does not prove a local CHK download")
    if any(start[key] == restart[key] for key in ("uri", "source_sha256")):
        raise ValueError(f"{path}: restart did not publish new content")
    if recovered != {"phase": "original-after-restart", "uri": start["uri"],
                     "download_sha256": start["source_sha256"]}:
        raise ValueError(f"{path}: restart did not recover the original CHK bytes")
    before = missing.get("wal_before_sha256")
    if (missing.keys() != {"phase", "exit", "diagnostic", "stdout", "image",
                           "wal_before_sha256", "wal_after_sha256"}
            or missing["phase"] != "missing-catalog" or type(missing["exit"]) is not int
            or missing["exit"] != 1 or missing["diagnostic"] != MISSING_CATALOG_DIAGNOSTIC
            or missing["stdout"] != [] or missing["image"] != "missing"
            or (before is not None and (not isinstance(before, str) or not SHA256.fullmatch(before)))
            or missing["wal_after_sha256"] != before):
        raise ValueError(f"{path}: missing catalog was not refused without changing state")
    return {"original_after_restart_sha256": recovered["download_sha256"], "missing_catalog_refused": True}


def validate(directory, system, *, runtime_programs):
    foreground_nodes = nodes(directory)
    auto_share = publication(directory / PUBLICATION)
    tree = observations(directory / fs_tree_evidence.LOG, 32 * 1024, fs_tree_evidence.OBSERVATION.encode("ascii"))
    if len(tree) != 1:
        raise ValueError(f"{directory}: expected one recursive FS download observation")
    credentials = observations(directory / CONSOLE, 64 * 1024, b"CREDENTIAL_OBSERVATION ")
    if (len(credentials) != 1 or credentials[0].get("command") != "gnunet-transport-certificate-creation"
            or not isinstance(digest := credentials[0].get("certificate_sha256"), str)
            or not SHA256.fullmatch(digest)):
        raise ValueError(f"{directory}: missing packaged transport certificate observation")
    native_runtime = {}
    if system in ELF_RUNTIME_SYSTEMS:
        library_rows = observations(directory / CONSOLE, 64 * 1024, elf_runtime.observation_prefix(system).encode("ascii"))
        native_runtime[f"{system.lower()}_runtime_executables"] = elf_runtime.validate(
            library_rows, directory / CONSOLE, runtime_programs, system)
    elif system == "Windows":
        library_rows = observations(directory / CONSOLE, 64 * 1024, windows_runtime.OBSERVATION.encode("ascii"))
        native_runtime["windows_runtime_executables"] = windows_runtime.validate(
            library_rows, directory / CONSOLE, runtime_programs)
    return {"foreground_nodes": foreground_nodes, **arm(directory / ARM),
            **arm_peers(directory),
            "resolver_cli": resolver_evidence.validate(directory / resolver_evidence.LOG, system),
            "transport_certificate_sha256": digest,
            "fs_publish_helper": fs_publish_evidence.validate(directory / fs_publish_evidence.LOG, system),
            "fs_tree": fs_tree_evidence.validate(tree[0]),
            "auto_share": auto_share, **native_runtime}
