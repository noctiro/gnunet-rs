#!/usr/bin/env python3
"""Compile the singleton SecretSharing caller against official C libraries."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import SECRETSHARING_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("secretsharing_caller", "ss_singleton_client", BUILDER.with_name("ss_singleton_client.c"),
                 BUILDER, (SECRETSHARING_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
