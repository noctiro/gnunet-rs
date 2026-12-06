"""Single-transport private peer configuration and public HELLO checks."""

from enum import StrEnum
import re
import socket
from urllib.parse import parse_qsl

from .identity import GNUNET_BASE32, parse_peer_line


class Transport(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    QUIC = "quic"

    @property
    def profile(self):
        return "peer_" + self

    @property
    def comparison_kind(self):
        return f"official-c-rust-direct-{self}-peer"

    @property
    def runtime_prefix(self):
        return f"gn-{self}-"

    @property
    def datagram(self):
        return self in (Transport.UDP, Transport.QUIC)

    @property
    def socket_type(self):
        return socket.SOCK_DGRAM if self.datagram else socket.SOCK_STREAM

    def rust_bind_flag(self, family):
        return {Transport.TCP: "--tcp-bind", Transport.UDP: f"--udp{family}-bind"}.get(self)

    def rust_bind_args(self, family):
        flag = self.rust_bind_flag(family)
        if flag is None:
            return ()  # The node reads the only QUIC bind from its configuration.
        return flag, endpoint(LOOPBACK[family], 0)

    @property
    def ready_pattern(self):
        return NODE_READY[self]

    @property
    def c_stop_status(self):
        # In the pinned reference UDP uses GNUNET_DAEMON_MAIN, which returns GNUNET_OK (1).
        return int(self is Transport.UDP)


C_START_ORDER = ("statistics", "resolver", "peerstore", "pils", "nat", "transport", "communicator", "core")
C_IPC_SERVICES = tuple(role for role in C_START_ORDER if role != "communicator")
RUST_SOCKETS = ("pils", "resolver", "namecache", "revocation", "gns", "transport", "peerstore",
                "core", "nat", "nse", "dht", "cadet", "setu")
RUST_TARGETS = {
    "rust_node": ("bin", "gnunet-node", "apps/gnunet-node/Cargo.toml"),
    "rust_hello": ("bin", "gnunet-hello", "apps/gnunet-hello/Cargo.toml"),
}
SIDES = ("c", "rust")
LOOPBACK = {4: "127.0.0.1", 6: "::1"}
CASES = {f"ipv{family}-{dialer}-dials": (family, dialer) for family in LOOPBACK for dialer in SIDES}
PEER_CHECKS = {
    "rust-node-owns-listener", "distinct-pils-identities", "dialer-imported-responder-hello",
    "rust-node-graceful-exit", "rust-node-stopped-on-request", "rust-node-clean-stop",
    "configuration-unchanged", "runtime-removed",
} | {f"{side}-{check}" for side in SIDES for check in (
    "exact-hello", "core-probe-ready", "core-probe-exchange", "core-probe-exit",
)} | {f"c-{role}-{check}" for role in C_START_ORDER for check in ("graceful-exit", "stopped-on-request")} | {
    f"c-{role}-{check}" for role in C_IPC_SERVICES for check in ("owns-listener", "socket-removed")
}
HELLO_LIMIT = 8192
START_SECONDS = 10
HELLO_RETRY_SECONDS = .15
HELLO_ATTEMPTS = 1 + int(START_SECONDS / HELLO_RETRY_SECONDS)
HELLO = re.compile(rb"gnunet://hello/([" + GNUNET_BASE32 + rb"]{52})/[" + GNUNET_BASE32
                   + rb"]{103}/[0-9]{1,20}(?:\?([^\s]+))?\n")
NODE_READY = {
    Transport.TCP: re.compile(rb"READY ([0-9a-f]{64}) tcp=(\S+) udp=none\n"),
    Transport.UDP: re.compile(rb"READY ([0-9a-f]{64}) tcp=none udp=(\S+)\n"),
    Transport.QUIC: re.compile(rb"READY ([0-9a-f]{64}) tcp=none udp=none quic=(\S+)\n"),
}
# The official raw QUIC actor loads these names relative to its working directory.
QUIC_CREDENTIALS = {"KEY_FILE": "cert.key", "CERT_FILE": "cert.crt"}


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def configuration(root, family, port, *, rust, transport=Transport.TCP, auxiliary_v4=None):
    state, ipc = root / "state", root / "ipc"
    services = RUST_SOCKETS if rust else C_IPC_SERVICES
    sockets = {name: ipc / (name if rust else name + ".sock") for name in services}
    family_disabled = "YES" if family == 4 else "NO"
    bind = endpoint(LOOPBACK[family], port)
    values = {
        "PATHS": {"GNUNET_HOME": root, "GNUNET_USER_RUNTIME_DIR": root,
                  "GNUNET_RUNTIME_DIR": ipc, "GNUNET_DATA_HOME": state},
        "PEER": {"PRIVATE_KEY": state / "peer.key"},
        "pils": {"SECRET_KEY_FILE": state / "pils-key"},
        "statistics": {"DATABASE": state / "statistics.db"},
        "peerstore": {"DATABASE": "sqlite", "USE_INCLUDED_HELLOS": "NO"},
        "peerstore-sqlite": {"FILENAME": state / "peerstore.sqlite"},
        "nat": {"ENABLE_UPNP": "NO", "ENABLE_IPSCAN": "NO", "USE_STUN": "NO", "STUN_SERVERS": '\"\"',
                "ENABLE_ICMP_CLIENT": "NO", "ENABLE_ICMP_SERVER": "NO", "RETURN_LOCAL_ADDRESSES": "YES",
                "DISABLEV6": family_disabled},
        "transport": {"USE_BURST_NAT": "NO"},
        "topology": {"TARGET-CONNECTION-COUNT": 0},
    }
    communicator = {"DISABLE_V6": family_disabled}
    communicator["BINDTO6" if transport is Transport.UDP and family == 6 else "BINDTO"] = bind
    if transport is Transport.UDP:
        communicator["DISABLE_BROADCAST"] = "YES"
        if not rust and family == 6:
            if not auxiliary_v4:
                raise ValueError("the C UDP communicator also requires an explicit IPv4 bind")
            communicator["BINDTO"] = endpoint(LOOPBACK[4], auxiliary_v4)
    if transport is Transport.QUIC and rust:
        communicator.update({key: root / file for key, file in QUIC_CREDENTIALS.items()})
    if not rust:
        # With scanning disabled the C NAT service reports only this address.
        communicator["HOLE_EXTERNAL"] = bind
    values[f"communicator-{transport}"] = communicator
    values["dhtu-ip"] = {"ENABLED": "NO"}
    for name, path in sockets.items():
        values.setdefault(name, {}).update(UNIXPATH=path, HOSTNAME="localhost", PORT=0,
                                          START_ON_DEMAND="NO", UNIX_MATCH_UID="YES", UNIX_MATCH_GID="NO")
    return values, sockets


def checked_hello(raw, address, transport=Transport.TCP):
    """Check the exported URL's shape and endpoint; import verifies its signature."""
    match = HELLO.fullmatch(raw)
    if len(raw) > HELLO_LIMIT or match is None:
        raise ValueError("expected one bounded, signed public HELLO URL")
    canonical, hex_peer = parse_peer_line(match[1] + b"\n")
    if match[2] is None:
        return None  # The normal initial PILS snapshot can be addressless.
    rows = parse_qsl(match[2].decode("ascii"), keep_blank_values=True, strict_parsing=True,
                     errors="strict", max_num_fields=1)
    if rows != [(transport, address)]:
        raise ValueError(f"signed HELLO must advertise exactly its original loopback {transport.upper()} endpoint")
    return canonical, hex_peer
