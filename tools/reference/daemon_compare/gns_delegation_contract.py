"""Finite local private PKEY and EDKEY delegation comparison."""

import re
from typing import NamedTuple

from . import gns_local_contract as local

PROFILE = "gns_local_delegation"
RUN_KIND = "official-c-gns-local-delegation"
PARENT = "comparison-delegation"
LEAF = "leaf"
MAX_CACHE_ATTEMPTS = 128
ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ZONE_KEY = re.compile(rb"[" + ALPHABET + rb"]{58}\n")
KEY_RECORD_TYPES = {"PKEY": 65536, "EDKEY": 65556}


class Child(NamedTuple):
    kind: str
    address: str

    @property
    def label(self):
        return "delegate-" + self.kind.lower()

    @property
    def creation_flags(self):
        return ("--ecdsa",) if self.kind == "PKEY" else ()


CHILDREN = (Child("PKEY", "192.0.2.91"), Child("EDKEY", "192.0.2.92"))
PARTICIPANTS = frozenset(local.RUST_TARGETS) | {
    "c_" + role.removeprefix("rust_") for role in local.RUST_TARGETS if role != "rust_helper"
}


def typed_zone_key(stdout, kind):
    if not ZONE_KEY.fullmatch(stdout) or ALPHABET.index(stdout[-2]) & 3:
        raise ValueError("invalid canonical GNS zone key")
    prefix = 0
    for char in stdout[:7]:
        prefix = (prefix << 5) | ALPHABET.index(char)
    # The first seven characters contain the 32-bit record type and three key bits.
    if prefix >> 3 != KEY_RECORD_TYPES[kind]:
        raise ValueError("wrong GNS zone key type: " + kind)
    return stdout[:-1].decode("ascii")


def exact_private_listing(stdout, zone, records):
    # NAMESTORE marks zone delegations critical when it normalizes the set.
    # Recordline represents private by omitting "p" and preserves "rC".
    expected = []
    for label, kind, value in records:
        flags = "rC" if kind in KEY_RECORD_TYPES else "r"
        header = f"{label}.{zone}:\n".encode("ascii")
        record = f"  {kind} {local.RECORD_LIFETIME_US} [{flags}] {value}\n".encode("ascii")
        expected.append((header, record))
    lines = stdout.splitlines(keepends=True)
    return len(lines) == 2 * len(expected) and sorted(zip(lines[::2], lines[1::2])) == sorted(expected)


SETUP = ("delegation-create-parent", "delegation-read-parent") + tuple(
    f"{child.label}-{name}" for child in CHILDREN
    for name in ("create", "read-key", "store-key", "store-leaf")
) + ("delegation-list-parent",) + tuple(f"{child.label}-list" for child in CHILDREN)
LOOKUPS = tuple(f"{child.label}-{name}" for child in CHILDREN for name in ("key", "answer"))
CHECKS = (
    {"delegation-parent-key", "delegation-private-parent", "namecache-storage-created",
     "namecache-sqlite-storage", "namecache-opens-sqlite", "local-delegation-projection", "delegation-distinct-zones",
     "reconciliation-inactive", "configuration-unchanged", "owned-runtime-removed"}
    | {f"{child.label}-{name}" for child in CHILDREN for name in ("child-public-key", "private-leaf")}
    | {f"{name}-exit" for name in SETUP}
    | {f"{name}-{check}" for name in LOOKUPS for check in ("exit", "exact", "original-gns-alive")}
    | {f"{daemon}-{check}" for daemon in local.daemon_roles("C-to-Rust")
       for check in ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed")}
)
