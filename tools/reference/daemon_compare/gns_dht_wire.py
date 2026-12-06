"""Correlate exact, pathless GNS blocks on the official local DHT MQ."""

from dataclasses import dataclass, field
from hashlib import sha256, sha512
from struct import Struct


PUT, GET, RESULT = 142, 143, 145
MONITOR_GET, MONITOR_RESULT, MONITOR_PUT = 149, 150, 151
_GNS_RECORD = 11
_DEMULTIPLEX = 1
_LAST_HOP = 0x8000
_PKEY, _EDKEY = 65536, 65556

# Match gnunet_wire::official::dht::ipc and gnunet_gnscrypto::Block.
_PUT = Struct("!HHIIIQ64s")
_GET = Struct("!HHIII64s8s")
_RESULT = Struct("!HHIIIII8sQ64s")
_MONITOR_GET = Struct("!HHIIIII64s")
_MONITOR_BLOCK = Struct("!HHIIIIIQ64s")
_BLOCK = Struct("!II32s64xQ")


@dataclass(frozen=True)
class BlockFingerprint:
    key: bytes = field(repr=False)
    expiration: int
    digest: bytes = field(repr=False)


@dataclass(frozen=True)
class Lookup:
    key: bytes = field(repr=False)
    rid: bytes = field(repr=False)


@dataclass(frozen=True)
class LookupResult:
    lookup: Lookup
    block: BlockFingerprint


def _prefix(frame, message_type, layout):
    if len(frame) < layout.size:
        raise ValueError("truncated local DHT frame")
    size, kind, *fields = layout.unpack_from(frame)
    if size != len(frame) or kind != message_type:
        raise ValueError("unexpected local DHT message type or length")
    return fields


def _exact_gns(block_type, options):
    # This observer covers exact queries with no recorded routes. Unknown
    # options accepted by the full codec are outside this comparison.
    if block_type != _GNS_RECORD or options & ~_DEMULTIPLEX:
        raise ValueError("expected exact, pathless GNS DHT traffic")


def block(payload):
    """Fingerprint one structurally valid block without retaining ciphertext."""
    if len(payload) < _BLOCK.size:
        raise ValueError("truncated GNS block")
    size, kind, derived_key, expiration = _BLOCK.unpack_from(payload)
    ciphertext_length = size - _BLOCK.size
    if (size != len(payload) or ciphertext_length > 65535 or kind not in (_PKEY, _EDKEY)
            or (kind == _EDKEY and ciphertext_length < 16)):
        raise ValueError("invalid GNS block extent or key type")
    return BlockFingerprint(sha512(derived_key).digest(), expiration, sha256(payload).digest())


def _dht_block(frame, prefix, key, expiration):
    fingerprint = block(memoryview(frame)[prefix:])
    if fingerprint.key != key or fingerprint.expiration != expiration:
        raise ValueError("local DHT envelope disagrees with the GNS block")
    return fingerprint


def publication(frame):
    """Read a PUT as evidence of submission, before any service processing."""
    kind, options, _replication, expiration, key = _prefix(frame, PUT, _PUT)
    _exact_gns(kind, options)
    return _dht_block(frame, _PUT.size, key, expiration)


def lookup(frame):
    """Read an exact local GNS GET and its opaque connection-local ID."""
    options, _replication, kind, key, rid = _prefix(frame, GET, _GET)
    _exact_gns(kind, options)
    if len(frame) != _GET.size:
        raise ValueError("unexpected extended query in GNS GET")
    return Lookup(key, rid)


def lookup_result(frame):
    """Read a local GNS RESULT that can be matched to the original GET."""
    kind, reserved, options, puts, gets, rid, expiration, key = _prefix(frame, RESULT, _RESULT)
    _exact_gns(kind, options)
    if reserved or puts or gets:
        raise ValueError("unexpected local DHT result metadata")
    return LookupResult(Lookup(key, rid), _dht_block(frame, _RESULT.size, key, expiration))


def monitored_get(frame):
    options, kind, hops, _replication, reserved, key = _prefix(frame, MONITOR_GET, _MONITOR_GET)
    _exact_gns(kind, options & ~_LAST_HOP)
    if reserved or len(frame) != _MONITOR_GET.size:
        raise ValueError("invalid GNS GET observation")
    return key, hops


def monitored_put(frame):
    options, kind, hops, _replication, path, expiration, key = _prefix(frame, MONITOR_PUT, _MONITOR_BLOCK)
    _exact_gns(kind, options & ~_LAST_HOP)
    if path:
        raise ValueError("unexpected GNS PUT path in monitor")
    return _dht_block(frame, _MONITOR_BLOCK.size, key, expiration), hops


def monitored_result(frame):
    kind, reserved, options, puts, gets, expiration, key = _prefix(frame, MONITOR_RESULT, _MONITOR_BLOCK)
    _exact_gns(kind, options)
    if reserved or puts or gets:
        raise ValueError("unexpected GNS RESULT metadata in monitor")
    return _dht_block(frame, _MONITOR_BLOCK.size, key, expiration)
