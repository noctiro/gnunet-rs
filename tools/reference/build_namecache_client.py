#!/usr/bin/env python3
"""Compile the NAMECACHE caller against official C libraries."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import GNSRECORD_LIBRARY, NAMECACHE_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("namecache", "namecache_client", BUILDER.with_name("namecache_client.c"),
                 BUILDER, (NAMECACHE_LIBRARY, GNSRECORD_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
