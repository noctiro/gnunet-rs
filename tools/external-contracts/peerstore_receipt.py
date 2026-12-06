#!/usr/bin/env python3
"""Export one frozen Linux PEERSTORE SQLite comparison as release evidence."""

import sqlite_service_receipt as sqlite
import peerstore_build as build
import peerstore_evidence as evidence


def profile_inputs():
    return sqlite.profile_inputs(evidence)


def assemble(root, source, rust_build, run, output, direction):
    return sqlite.assemble(evidence, build, "peerstore-sqlite", root, source, rust_build, run, output, direction)


if __name__ == "__main__":
    sqlite.main(__doc__, evidence, assemble)
