"""Shared direct-peer topology and TEST-block monitor observations."""

from .dht_contract import C_IPV4_PORT

PEER_DIRECTIONS = {"C-to-Rust": ("c", "rust"), "Rust-to-C": ("rust", "c")}
PEER_PORTS = {"c": C_IPV4_PORT, "rust": C_IPV4_PORT + 1}


def test_block_line(label, key, data):
    return f"{label} (end of time): type 8, key `{key}', data `{data}'"
