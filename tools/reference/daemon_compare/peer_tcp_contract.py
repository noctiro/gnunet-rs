"""The normal Linux TCP peer comparison shared by the runner and CI."""

import sys

from .linux_socket import decode_proc_endpoint
from .peer_topology import (
    CASES, C_IPC_SERVICES, C_START_ORDER, HELLO_ATTEMPTS, HELLO_LIMIT,
    LOOPBACK, PEER_CHECKS, RUST_TARGETS, SIDES, Transport, checked_hello, configuration, endpoint,
)

PROFILE = Transport.TCP.profile
RUN_KIND = Transport.TCP.comparison_kind
RUNTIME_PREFIX = Transport.TCP.runtime_prefix
TCP_TABLE_BYTES = 64 * 1024
SOCKET_FD_BYTES = 16 * 1024
CHECKS = PEER_CHECKS | {"c-communicator-owns-tcp-listener", "rust-node-owns-tcp-listener", "owned-directed-tcp-circuit"}


def tcp_rows(table, byteorder=sys.byteorder):
    """Read Linux's family-specific addresses in native-endian 32-bit words."""
    for row in table.splitlines()[1:]:
        fields = row.split()
        if len(fields) < 10:
            raise ValueError("incomplete Linux TCP row")
        if fields[3] in ("01", "0A") and fields[9] != "0":  # ESTABLISHED and LISTEN.
            inode = int(fields[9])
            if inode <= 0:
                raise ValueError("invalid Linux TCP socket inode")
            yield fields[3], decode_proc_endpoint(fields[1], byteorder), decode_proc_endpoint(fields[2], byteorder), inode


def owned_listener(rows, inodes, expected):
    return next((inode for state, local, _, inode in rows
                 if state == "0A" and local == expected and inode in inodes), None)


def directed_circuit(rows, source_fds, destination_fds, source_host, destination):
    """Prove the two original socket owners share the directed loopback tuple."""
    accepted = {remote: inode for state, local, remote, inode in rows
                if state == "01" and local == destination and inode in destination_fds}
    for state, local, remote, inode in rows:
        if (state == "01" and inode in source_fds and remote == destination and local[0] == source_host
                and local[1] != 0 and local != destination and local in accepted and inode != accepted[local]):
            return {"source": endpoint(*local), "destination": endpoint(*remote),
                    "outgoing_inode": inode, "accepted_inode": accepted[local]}
    return None
