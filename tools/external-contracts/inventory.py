"""Identity and validation shared by the release inventory tools."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "spec/gnunet/external"
REVISION = "346358e26d4dcc2dc4f51bef5d52dca29c7d8165"
SUBSYSTEMS = tuple("util statistics testbed arm peerstore nat nat-auto pils transport core nse hostlist topology dns identity namecache namestore datacache datastore dht cadet seti setu regex revocation vpn gns zonemaster fs exit pt reclaim messenger rest".split())
FOUNDATIONS = tuple("wire crypto hello block gnsrecord service-runtime storage-contracts reference-harness".split())


class Invalid(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Invalid(message)


def indexed(rows, label):
    need(isinstance(rows, list), "invalid " + label)
    result = {}
    for row in rows:
        need(isinstance(row, dict) and isinstance(row.get("id"), str), "invalid " + label + " identity")
        need(row["id"] not in result, "duplicate " + label + ": " + row["id"])
        result[row["id"]] = row
    return result


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
