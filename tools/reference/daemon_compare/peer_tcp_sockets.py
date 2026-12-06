"""Read owned Linux TCP listeners and circuits for private peer fixtures."""

from pathlib import Path

from .linux_socket import owned_socket_fds
from .peer_nodes import bounded_output
from .peer_tcp_contract import TCP_TABLE_BYTES, tcp_rows


def owned_sockets(owner):
    return owned_socket_fds(owner["process"])


def owned_inodes(owner):
    return {inode for _, inode in owned_sockets(owner)}


def selected_table(family):
    return Path("/proc/net/tcp6" if family == 6 else "/proc/net/tcp")


def read_table(family):
    return bounded_output(selected_table(family), TCP_TABLE_BYTES)


def read_tcp(family):
    return tuple(tcp_rows(read_table(family).decode("ascii")))
