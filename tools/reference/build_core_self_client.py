#!/usr/bin/env python3
"""Compile the local CORE probe against an independently built official CORE."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import CORE_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("core", "core-self-client", BUILDER.with_name("core_self_client.c"),
                 BUILDER, (CORE_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
