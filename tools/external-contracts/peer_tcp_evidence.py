#!/usr/bin/env python3
"""Replay the original Linux TCP peer comparison for the release gate."""

from direct_peer_evidence import cli, Transport
from peer_tcp_result import peer_tcp_case_refs, require_peer_tcp_case


def replay(directory, case, row, report, *, images):
    require_peer_tcp_case(directory, case, row, report, images=images)
    return peer_tcp_case_refs(row)


if __name__ == "__main__":
    cli(Transport.TCP, replay)
