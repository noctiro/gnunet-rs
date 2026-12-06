#!/usr/bin/env python3
"""Assemble a Linux UDP peer release receipt."""

import direct_peer_receipt as receipt
from peer_udp_evidence import replay, Transport


def profile_inputs():
    return receipt.profile_inputs(Transport.UDP)


if __name__ == "__main__":
    receipt.cli(Transport.UDP, replay)
