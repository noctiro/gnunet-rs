"""Identify the original UDP sockets of owned Linux peers on exact loopback endpoints."""

from ipaddress import ip_address
from pathlib import Path
import sys
from typing import NamedTuple

from .linux_socket import decode_proc_endpoint, owned_socket_fds
from .peer_topology import endpoint


UDP_TABLE_BYTES = 64 * 1024
_TABLE = {4: Path("/proc/net/udp"), 6: Path("/proc/net/udp6")}
_UNSPECIFIED = {4: ("0.0.0.0", 0), 6: ("::", 0)}
_ENDPOINT_LENGTH = {4: 13, 6: 37}


class SocketOwner(NamedTuple):
    pid: int
    address: tuple[str, int]
    inodes: frozenset[int]


class Observation(NamedTuple):
    bindings: dict
    table: bytes
    before: dict
    after: dict


def udp_rows(table, family, *, byteorder=sys.byteorder):
    """Read live socket rows using the kernel's family-specific address width."""
    if family not in _TABLE:
        raise ValueError("UDP socket observation needs IPv4 or IPv6")
    if len(table) > UDP_TABLE_BYTES:
        raise ValueError("Linux UDP table exceeded the observation bound")
    lines = iter(table.decode("ascii").splitlines())
    if next(lines, "").split()[:2] != ["sl", "local_address"]:
        raise ValueError("invalid Linux UDP table header")
    width = _ENDPOINT_LENGTH[family]
    seen = set()
    for row in lines:
        fields = row.split()
        if (len(fields) < 10 or len(fields[1]) != width or len(fields[2]) != width
                or not fields[9].isdecimal()):
            raise ValueError("invalid Linux UDP table row")
        inode = int(fields[9])
        if inode == 0:
            continue
        if inode in seen:
            raise ValueError("duplicate socket inode in Linux UDP table")
        seen.add(inode)
        local, remote = (decode_proc_endpoint(field, byteorder) for field in fields[1:3])
        yield fields[3], local, remote, inode


def match_sockets(table, owners, family, *, byteorder=sys.byteorder):
    """Match one unconnected socket at each exact address and prove distinct ownership.

    Missing observations can be retried during startup. Ambiguous endpoints
    or descriptors shared with another peer invalidate the observation.
    """
    snapshots = tuple(owners.items())
    if (not snapshots or len({owner.pid for _, owner in snapshots}) != len(snapshots)
            or len({owner.address for _, owner in snapshots}) != len(snapshots)):
        raise ValueError("UDP peers must have distinct processes and endpoints")
    targets = {}
    for role, owner in snapshots:
        host, port = owner.address
        address = ip_address(host)
        if (type(owner.pid) is not int or owner.pid <= 0 or address.version != family
                or not address.is_loopback or address.compressed != host
                or type(port) is not int or not 0 < port <= 65535):
            raise ValueError("UDP peer observation needs a live owner and exact loopback endpoint")
        targets[owner.address] = role, owner

    matched = {}
    seen = set()
    for state, local, remote, inode in udp_rows(table, family, byteorder=byteorder):
        if (target := targets.get(local)) is None:
            continue
        role, owner = target
        if role in seen:
            raise ValueError("UDP peer endpoint is shared by multiple sockets")
        seen.add(role)
        # Linux uses TCP_CLOSE (07) for an unconnected UDP socket. The
        # zero remote endpoint independently confirms no connected peer.
        if state != "07" or remote != _UNSPECIFIED[family] or inode not in owner.inodes:
            continue
        if any(inode in other.inodes for other_role, other in snapshots if other_role != role):
            raise ValueError("UDP socket is shared by multiple peer processes")
        matched[role] = {"pid": owner.pid, "inode": inode, "address": endpoint(*local)}
    return matched if len(matched) == len(snapshots) else None


def capture(family, owners):
    """Take a bounded table/descriptor observation without touching the peer sockets.

    ``owners`` maps role to ``(harness-owned child, (host, port))``. The
    caller owns the private network namespace and each child's lifecycle.
    """
    if family not in _TABLE:
        raise ValueError("UDP socket observation needs IPv4 or IPv6")

    def sweep():
        return {role: owned_socket_fds(child) for role, (child, _) in owners.items()}

    before = sweep()
    with _TABLE[family].open("rb") as stream:
        table = stream.read(UDP_TABLE_BYTES + 1)
    # Only credit descriptors observed on both sides of the table read.
    after = sweep()
    stable = {role: SocketOwner(child.pid, address, frozenset(inode for _, inode in before[role]) &
                                frozenset(inode for _, inode in after[role]))
              for role, (child, address) in owners.items()}
    if (bindings := match_sockets(table, stable, family)) is not None:
        return Observation(bindings, table, before, after)
    return None


def observe(family, owners):
    if (observation := capture(family, owners)) is not None:
        return observation.bindings
    return None
