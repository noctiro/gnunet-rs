#!/usr/bin/env python3
"""Replay the original Linux UDP peer comparison for the release gate."""

from dataclasses import asdict

from direct_peer_evidence import cli, Transport
from peer_udp_result import replay_peer_udp_case


def replay(directory, case, row, report, *, images):
    result = replay_peer_udp_case(directory, case, row, report, images=images)
    return (asdict(artifact) for artifact in result.artifacts)


if __name__ == "__main__":
    cli(Transport.UDP, replay)
