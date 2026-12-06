#!/usr/bin/env python3
"""Compile the CORE peer probe against an official peer build."""
from dataclasses import replace
from pathlib import Path

from build_api_probe import ApiProbe
from daemon_compare.peer_topology import Transport
from reference.build_targets import CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe(Transport.TCP.profile, "core-peer-client", BUILDER.with_name("core_peer_client.c"),
                 BUILDER, (CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY, UTIL_LIBRARY))


def build(reference, output):
    if reference.profile not in {transport.profile for transport in Transport}:
        raise ValueError("CORE peer probe requires a verified peer reference build")
    return replace(PROBE, profile=reference.profile).build(reference, output)


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
