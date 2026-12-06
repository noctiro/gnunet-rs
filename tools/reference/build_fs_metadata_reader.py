#!/usr/bin/env python3
"""Build the FS metadata reader against the official public APIs."""
from pathlib import Path

from build_api_probe import ApiProbe
from reference.build_targets import DATASTORE_LIBRARY
from reference.layout import FS_LIBRARY, UTIL_LIBRARY


BUILDER = Path(__file__).resolve()
PROBE = ApiProbe("fs_metadata", "fs_metadata_reader", BUILDER.with_name("fs") / "metadata_reader.c",
                 BUILDER, (FS_LIBRARY, DATASTORE_LIBRARY, UTIL_LIBRARY))
build = PROBE.build


if __name__ == "__main__":
    raise SystemExit(PROBE.cli(__doc__))
