#!/usr/bin/env python3
"""Compile the DNS pre-resolution caller against the official public API."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import DNS_LIBRARY
from reference.layout import UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("dns_caller", "dns_client", BUILDER.with_name("dns") / "client.c",
                 BUILDER, (DNS_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
