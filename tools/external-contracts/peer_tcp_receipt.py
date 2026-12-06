#!/usr/bin/env python3
"""Assemble a Linux TCP peer release receipt."""

import direct_peer_receipt as receipt
from peer_tcp_evidence import replay, Transport


def profile_inputs():
    return receipt.profile_inputs(Transport.TCP)


if __name__ == "__main__":
    receipt.cli(Transport.TCP, replay)
