"""Verified DATASTORE exchanges and persisted-record reads over official IPC."""

from contextlib import nullcontext
from dataclasses import dataclass
from hashlib import sha512
from pathlib import Path
import socket
from struct import Struct

from ipc_workload import HEADER, connect, exercise as _exercise, read_exact, send


DEFAULT_PAYLOAD_BYTES = 1024
MAX_PAYLOAD_BYTES = 32 * 1024
# Keep a populated database comfortably below the fixture's 32 MB quota.
MAX_RETAINED_BYTES = 16 * 1024 * 1024
MAX_RETAINED_RECORDS = 8192

# The layout mirrors crates/gnunet-wire/src/official/datastore.rs.
_STATUS, _PUT, _GET, _DATA, _END, _REMOVE, _GET_KEY = 94, 95, 97, 100, 101, 102, 104
_STATUS_FIELDS = Struct("!iQ")
_GET_FIELDS = Struct("!IQI")
_DATA_FIELDS = Struct("!6I4xQQ")
_KEY_BYTES = 64
MIN_PAYLOAD_BYTES = _SEED_BYTES = 8

_TEST_TYPE = 8
_PRIORITY, _ANONYMITY, _REPLICATION = 17, 2, 3
_EXPIRATION_2100 = 4_102_444_800_000_000  # Official Unix epoch microseconds.
_DATA_END = HEADER.pack(HEADER.size, _END)


def _get(kind, key=b""):
    message = _GET_KEY if key else _GET
    return (HEADER.pack(HEADER.size + _GET_FIELDS.size + len(key), message)
            + _GET_FIELDS.pack(kind, 0, 0) + key)


def verify_empty(peer: socket.socket, deadline: float) -> None:
    """Check service and SQLite readiness on a new database without writing."""
    send(peer, _get(0), deadline)  # TYPE_ANY, seeking from the first UID.
    reply = memoryview(bytearray(HEADER.size))
    read_exact(peer, reply, deadline)
    if reply != _DATA_END:
        raise ValueError("DATASTORE fresh database did not return an exact DATA_END")


def _record(message, fields, key, payload):
    length = HEADER.size + len(fields) + len(key) + len(payload)
    return HEADER.pack(length, message) + fields + key + payload


@dataclass(frozen=True)
class _Selector:
    prefix: bytes
    key: bytes
    request: bytes

    @classmethod
    def make(cls, seed, tail):
        prefix = seed.to_bytes(_SEED_BYTES, "big")
        digest = sha512(prefix)
        digest.update(tail)
        key = digest.digest()
        return cls(prefix, key, _get(_TEST_TYPE, key))


class _Replies:
    def __init__(self, tail):
        self.tail = tail
        payload_bytes = _SEED_BYTES + len(tail)
        self.metadata = (0, payload_bytes, _TEST_TYPE, _PRIORITY, _ANONYMITY, _REPLICATION)
        self.header = memoryview(bytearray(HEADER.size))
        self.status_fields = memoryview(bytearray(_STATUS_FIELDS.size))
        key_end = _DATA_FIELDS.size + _KEY_BYTES
        self.data = memoryview(bytearray(key_end + payload_bytes))
        self.data_header = HEADER.pack(HEADER.size + self.data.nbytes, _DATA)
        self.read_key = self.data[_DATA_FIELDS.size:key_end]
        self.read_prefix = self.data[key_end:key_end + _SEED_BYTES]
        self.read_tail = self.data[key_end + _SEED_BYTES:]

    def check_status(self, peer, operation, deadline):
        read_exact(peer, self.header, deadline)
        size, kind = HEADER.unpack(self.header)
        suffix_size = size - HEADER.size - self.status_fields.nbytes
        if kind != _STATUS or suffix_size < 0:
            raise ValueError(f"DATASTORE {operation} did not return a STATUS frame")
        read_exact(peer, self.status_fields, deadline)
        code, _ = _STATUS_FIELDS.unpack(self.status_fields)  # Admission hint can differ by backend.
        if suffix_size:
            suffix = memoryview(bytearray(suffix_size))
            read_exact(peer, suffix, deadline)
            if suffix[-1] != 0:
                raise ValueError(f"DATASTORE {operation} returned an unterminated status diagnostic")
        if code != 1:
            raise ValueError(f"DATASTORE {operation} returned status {code}, expected success")

    def put_packet(self, selector):
        return _record(_PUT, _DATA_FIELDS.pack(*self.metadata, 0, _EXPIRATION_2100),
                       selector.key, selector.prefix + self.tail)

    def lookup(self, peer, selector, deadline):
        send(peer, selector.request, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != self.data_header:
            raise ValueError("DATASTORE keyed GET did not return one expected DATA frame")
        read_exact(peer, self.data, deadline)
        fields = _DATA_FIELDS.unpack_from(self.data)
        # UIDs belong to each backend, and alignment bytes are not metadata.
        if fields[:6] != self.metadata or fields[-1] != _EXPIRATION_2100:
            raise ValueError("DATASTORE keyed GET returned unexpected record metadata")
        if self.read_key != selector.key or self.read_prefix != selector.prefix or self.read_tail != self.tail:
            raise ValueError("DATASTORE keyed GET returned an unexpected key or payload")


class _Exchange:
    def __init__(self, seed, tail):
        self.selector = _Selector.make(seed, tail)
        self.replies = _Replies(tail)
        self.put = self.replies.put_packet(self.selector)
        # The official REMOVE identifies the row by key and content only.
        fields = _DATA_FIELDS.pack(0, _SEED_BYTES + len(tail), 0, 0, 0, 0, 0, 0)
        self.remove = _record(_REMOVE, fields, self.selector.key, self.selector.prefix + tail)

    def run(self, peer, _sequence, deadline):
        send(peer, self.put, deadline)
        self.replies.check_status(peer, "PUT", deadline)
        self.replies.lookup(peer, self.selector, deadline)
        send(peer, self.remove, deadline)
        self.replies.check_status(peer, "REMOVE", deadline)


def _tail(payload_bytes):
    if type(payload_bytes) is not int or not MIN_PAYLOAD_BYTES <= payload_bytes <= MAX_PAYLOAD_BYTES:
        raise ValueError(f"DATASTORE payload must be in {MIN_PAYLOAD_BYTES}..{MAX_PAYLOAD_BYTES} bytes")
    return bytes(index % 256 for index in range(payload_bytes - _SEED_BYTES))


def _record_rate(result, tail):
    payload_bytes = _SEED_BYTES + len(tail)
    return {**result, "payload_bytes": payload_bytes,
            "verified_record_bytes_per_second": result["operations_per_second"] * payload_bytes}


class Records:
    """Identical record shape on both sides, with one active row per client."""

    def __init__(self, payload_bytes=DEFAULT_PAYLOAD_BYTES):
        self.tail = _tail(payload_bytes)

    def ready(self, peer: socket.socket, deadline: float) -> None:
        verify_empty(peer, deadline)
        _Exchange(0, self.tail).run(peer, 1, deadline)

    def exercise(self, endpoint: Path, *, warmup: int, operations: int, concurrency: int,
                 timeout: float, measurement=nullcontext) -> dict:
        result = _exercise(
            endpoint, make_exchange=lambda index: _Exchange(index, self.tail).run,
            warmup=warmup, operations=operations, concurrency=concurrency, timeout=timeout,
            measurement=measurement, connector=connect,
        )
        return _record_rate(result, self.tail)


def validate_retained_size(count, payload_bytes):
    if (type(count) is not int or not 2 <= count <= MAX_RETAINED_RECORDS
            or count * payload_bytes > MAX_RETAINED_BYTES):
        raise ValueError(f"retained DATASTORE fixture requires 2..{MAX_RETAINED_RECORDS} records"
                         f" and at most {MAX_RETAINED_BYTES} payload bytes")


class RetainedRecords:
    """Populate once, then check and read rotating keys after a service restart."""

    def __init__(self, count, payload_bytes):
        self.tail = _tail(payload_bytes)
        validate_retained_size(count, payload_bytes)
        # Keep queries and prefixes, not an extra copy of every payload.
        self.selectors = tuple(_Selector.make(seed, self.tail) for seed in range(1, count + 1))

    def seed(self, peer, deadline):
        replies = _Replies(self.tail)
        for selector in self.selectors:
            send(peer, replies.put_packet(selector), deadline)
            replies.check_status(peer, "PUT", deadline)

    def ready(self, peer, deadline):
        _Replies(self.tail).lookup(peer, self.selectors[0], deadline)

    def verify(self, peer, deadline):
        replies = _Replies(self.tail)
        for selector in self.selectors:
            replies.lookup(peer, selector, deadline)

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        def client(index):
            replies = _Replies(self.tail)

            def lookup(peer, sequence, deadline):
                position = ((sequence - 1) * concurrency + index) % len(self.selectors)
                replies.lookup(peer, self.selectors[position], deadline)

            return lookup

        result = _exercise(endpoint, make_exchange=client, warmup=warmup, operations=operations,
                           concurrency=concurrency, timeout=timeout, measurement=measurement, connector=connect)
        return _record_rate(result, self.tail)
