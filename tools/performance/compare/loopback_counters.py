"""Measure Linux private-loopback network cost at workload boundaries."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


PROC_NET = Path("/proc/self/net")
LOOPBACK_METRICS = ("loopback_tx_bytes", "loopback_tx_packets")
TCP_RETRANSMITS = "tcp_retransmitted_segments"
OVERHEAD = "overhead_bytes_per_payload_byte"
NETWORK_SCOPE = {
    "loopback_tx": "Linux lo interface TX only, both directions and all protocols; not physical link frames",
    TCP_RETRANSMITS: "Linux TCP RetransSegs in the private network namespace",
    "boundaries": "Harness observations bracketing the verified workload, outside its clocks",
    "overhead": "(loopback TX bytes minus verified DATA bytes) divided by verified DATA bytes",
}


@dataclass(frozen=True)
class Snapshot:
    loopback_tx_bytes: int
    loopback_tx_packets: int
    tcp_retransmitted_segments: int | None


def _counter(text: str) -> int:
    if not text.isascii() or not text.isdecimal():
        raise ValueError("invalid Linux network counter")
    return int(text)


def _loopback_tx(text: str) -> tuple[int, int]:
    lines = text.splitlines()
    header = lines[1].split("|") if len(lines) >= 2 else []
    if len(header) != 3:
        raise ValueError("invalid Linux interface counter header")
    receive, transmit = (part.split() for part in header[1:])
    if any(transmit.count(name) != 1 for name in ("bytes", "packets")):
        raise ValueError("Linux interface header lacks unique TX counters")
    tx_bytes, tx_packets = (len(receive) + transmit.index(name) for name in ("bytes", "packets"))
    for line in lines[2:]:
        interface, _, values = line.partition(":")
        if interface.strip() == "lo":
            fields = values.split()
            if len(fields) != len(receive) + len(transmit):
                raise ValueError("incomplete Linux loopback counters")
            return _counter(fields[tx_bytes]), _counter(fields[tx_packets])
    raise ValueError("no Linux loopback counters")


def _tcp_retransmits(text: str) -> int | None:
    rows = [line.split()[1:] for line in text.splitlines() if line.startswith("Tcp:")]
    if not rows:
        return None
    if len(rows) != 2 or len(rows[0]) != len(rows[1]) or rows[0].count("RetransSegs") > 1:
        raise ValueError("inconsistent Linux TCP SNMP counters")
    names, values = rows
    return _counter(values[names.index("RetransSegs")]) if "RetransSegs" in names else None


def network_metrics(*, tcp):
    return (*LOOPBACK_METRICS, TCP_RETRANSMITS) if tcp else LOOPBACK_METRICS


def snapshot(*, tcp=True) -> Snapshot:
    """Observe counters from the caller's already verified private namespace."""
    tx_bytes, tx_packets = _loopback_tx((PROC_NET / "dev").read_text(encoding="ascii"))
    if not tcp:
        return Snapshot(tx_bytes, tx_packets, None)
    try:
        tcp_stats = (PROC_NET / "snmp").read_text(encoding="ascii")
    except (FileNotFoundError, PermissionError):
        return Snapshot(tx_bytes, tx_packets, None)
    return Snapshot(tx_bytes, tx_packets, _tcp_retransmits(tcp_stats))


def deltas(before: Snapshot, after: Snapshot, *, tcp=True, verified_payload_bytes: int | None = None) -> dict:
    result = {}
    for name in network_metrics(tcp=tcp):
        start, end = getattr(before, name), getattr(after, name)
        if start is None or end is None:
            result[name] = None
        elif end < start:
            raise ValueError(f"Linux network counter moved backwards: {name}")
        else:
            result[name] = end - start
    if verified_payload_bytes is not None:
        if type(verified_payload_bytes) is not int or verified_payload_bytes <= 0:
            raise ValueError("network overhead requires positive verified DATA bytes")
        extra = result["loopback_tx_bytes"] - verified_payload_bytes
        result[OVERHEAD] = extra / verified_payload_bytes if extra >= 0 else None
    return result
