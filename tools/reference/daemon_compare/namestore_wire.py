"""Inspect the official NAMESTORE frames used by the publication comparison."""

from dataclasses import dataclass, field
from enum import IntEnum
from struct import Struct


LOOKUP = 437
LOOKUP_RESPONSE = 438
MONITOR_START = 441
MONITOR_SYNC = 442
RECORD_RESULT = 443
MONITOR_NEXT = 444
ITERATION_START = 445
ITERATION_NEXT = 447
ITERATION_END = 449

_HEADER = Struct("!HH")
_LOOKUP = Struct("!IHHHH")
_LOOKUP_RESPONSE = Struct("!IHHHhHH")
_RECORD_RESULT = Struct("!IQHHHH")
_RECORD = Struct("!QHHI")
_KEY_SIZE = 36  # BE32 blindable key type followed by 32 opaque bytes.
_KEY_TYPES = (65536, 65556)  # ECDSA and EdDSA
PRIVATE, RELATIVE, MAINTENANCE = 0x8000, 0x4000, 0x2000
_TOMBSTONE = 65559


class LookupStatus(IntEnum):
    ERROR = -1
    ABSENT = 0
    FOUND = 1


@dataclass(frozen=True)
class Scope:
    label: bytes
    _zone: bytes = field(repr=False)


@dataclass(frozen=True)
class Record:
    expiration: int
    flags: int
    record_type: int
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class Records:
    entries: tuple[Record, ...]

    def __len__(self):
        return len(self.entries)

    @property
    def has_private_relative(self):
        required = PRIVATE | RELATIVE
        return any(record.flags & required == required
                   and not record.flags & MAINTENANCE
                   and record.record_type != _TOMBSTONE for record in self.entries)

    @property
    def is_withdrawal(self):
        # Rust NAMESTORE emits this marker for a private-only label. The
        # comparison fixture has no apex nickname or other maintenance data.
        if len(self.entries) != 1:
            return False
        record, = self.entries
        return (record.record_type == _TOMBSTONE and record.flags == PRIVATE | MAINTENANCE
                and record.expiration > 0 and not record.data)


@dataclass(frozen=True)
class LookupRequest:
    rid: int
    scope: Scope
    filter: int


@dataclass(frozen=True)
class LookupResponse:
    rid: int
    scope: Scope
    status: LookupStatus
    records: Records


@dataclass(frozen=True)
class RecordResult:
    rid: int
    scope: Scope
    expiration: int
    records: Records


def message_type(frame):
    if len(frame) < _HEADER.size:
        raise ValueError("truncated GNUnet frame header")
    size, kind = _HEADER.unpack_from(frame)
    if size != len(frame):
        raise ValueError("GNUnet frame length mismatch")
    return kind


def _prefix(frame, kind, layout):
    end = _HEADER.size + layout.size
    if message_type(frame) != kind or len(frame) < end:
        raise ValueError("unexpected NAMESTORE message or truncated prefix")
    return layout.unpack_from(frame, _HEADER.size), end


def _scope(frame, start, key_size, label_size):
    key_end = start + key_size
    end = key_end + label_size
    if key_size != _KEY_SIZE or label_size < 2 or len(frame) < end:
        raise ValueError("invalid NAMESTORE key or label size")
    if int.from_bytes(frame[start:start + 4], "big") not in _KEY_TYPES:
        raise ValueError("invalid NAMESTORE key type")
    if frame[end - 1] != 0 or 0 in frame[key_end:end - 1]:
        raise ValueError("noncanonical NAMESTORE label")
    return Scope(frame[key_end:end - 1], frame[start:key_end]), end


def _records(frame, start, count, length):
    if len(frame) != start + length or count == 0 and length != 0:
        raise ValueError("NAMESTORE record serialization length mismatch")
    records = []
    for _ in range(count):
        if len(frame) - start < _RECORD.size:
            raise ValueError("truncated NAMESTORE record header")
        expiry, data_size, flags, record_type = _RECORD.unpack_from(frame, start)
        start += _RECORD.size
        end = start + data_size
        if len(frame) < end:
            raise ValueError("truncated NAMESTORE record value")
        records.append(Record(expiry, flags, record_type, frame[start:end]))
        start = end
    if any(frame[start:]):
        raise ValueError("nonzero NAMESTORE record padding")
    return Records(tuple(records))


def lookup_request(frame):
    (rid, label_size, reserved, filter_flags, key_size), start = _prefix(frame, LOOKUP, _LOOKUP)
    scope, end = _scope(frame, start, key_size, label_size)
    if len(frame) != end or reserved:
        raise ValueError("invalid NAMESTORE lookup request extent or reserved bits")
    return LookupRequest(rid, scope, filter_flags)


def lookup_response(frame):
    (rid, label_size, length, count, found, reserved, key_size), start = _prefix(
        frame, LOOKUP_RESPONSE, _LOOKUP_RESPONSE)
    status = LookupStatus(found)
    if reserved or status != LookupStatus.FOUND and count != 0:
        raise ValueError("invalid NAMESTORE lookup response status or reserved bits")
    scope, end = _scope(frame, start, key_size, label_size)
    return LookupResponse(rid, scope, status, _records(frame, end, count, length))


def record_result(frame):
    (rid, expiry, label_size, length, count, key_size), start = _prefix(
        frame, RECORD_RESULT, _RECORD_RESULT)
    scope, end = _scope(frame, start, key_size, label_size)
    return RecordResult(rid, scope, expiry, _records(frame, end, count, length))
