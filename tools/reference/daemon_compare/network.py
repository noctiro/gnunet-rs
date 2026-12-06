"""Verify the Linux namespace before a comparison opens network endpoints."""
import os
from pathlib import Path
import socket

NETNS = Path("/proc/self/ns/net")


def require_private_network():
    parent = os.environ.get("GNUNET_REFERENCE_PARENT_NETNS", "")
    current = NETNS.stat().st_ino
    if (os.geteuid() == 0 or not parent.isascii() or not parent.isdecimal() or int(parent) in (0, current)
            or {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise ValueError("comparison requires the unprivileged private loopback namespace")
    return {"parent_netns": int(parent), "netns": current}
