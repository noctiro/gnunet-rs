#!/usr/bin/env python3
"""Compile the DV CORE payload probe against the official reference build."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("dv", "dv-core-client", BUILDER.with_name("dv_core_client.c"),
                 BUILDER, (CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
