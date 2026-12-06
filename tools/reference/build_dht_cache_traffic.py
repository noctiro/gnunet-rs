#!/usr/bin/env python3
"""Compile the DHT cache driver against a verified official DHT build."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import DHT_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("dht", "dht-cache-traffic", BUILDER.with_name("dht_cache_traffic.c"),
                 BUILDER, (DHT_LIBRARY, UTIL_LIBRARY), cflags=("-O2",))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
