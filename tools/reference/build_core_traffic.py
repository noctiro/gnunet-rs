#!/usr/bin/env python3
"""Compile the CORE traffic driver against a verified official peer build."""
import argparse
from pathlib import Path
import subprocess

from build_api_probe import ApiProbe
from daemon_compare.inputs import ReferenceBuild
from daemon_compare.peer_topology import Transport
from reference.build_targets import CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBES = {transport.profile: ApiProbe(transport.profile, "core-traffic", BUILDER.with_name("core_traffic.c"),
                                      BUILDER, (CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY, UTIL_LIBRARY),
                                      cflags=("-O2",), self_test=("--check-pacing",)) for transport in Transport}


def build(reference, output):
    if reference.profile not in PROBES:
        raise ValueError("CORE traffic requires a verified official peer build")
    return PROBES[reference.profile].build(reference, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="official C build receipt")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the probe and its receipt")
    parser.add_argument("--transport", type=Transport, choices=tuple(Transport), default=Transport.TCP)
    args = parser.parse_args()
    try:
        print(build(ReferenceBuild.load(args.reference, args.transport.profile), args.output))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
