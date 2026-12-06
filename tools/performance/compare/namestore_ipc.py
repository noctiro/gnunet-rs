"""Measure a private SQLite NAMESTORE replacement and exact lookup over IPC."""

from contextlib import nullcontext
from pathlib import Path
from struct import Struct

from daemon_compare.namestore_wire import LOOKUP, LOOKUP_RESPONSE, PRIVATE, LookupStatus, Scope, lookup_response
from ipc_workload import HEADER, connect, exercise as _exercise, read_exact, send


# Official RECORD_STORE and GENERIC_RESPONSE (namestore.h).
_STORE, _STORE_RESULT = 435, 436
_STORE_FIELDS = Struct("!I4H")
_SET_FIELDS = Struct("!4H")
_LOOKUP_FIELDS = Struct("!I4H")
_STORE_RESULT_FIELDS = Struct("!II")
_RECORD = Struct("!QHHI")
_U32 = Struct("!I")
_LOOKUP_RESPONSE_FIELDS_SIZE = 16  # LabelLookupResponseMessage body before key/label.

PAYLOAD_BYTES = 4
_A = 1
_SUCCESS = 0  # GNUNET_EC_NONE.
_EXPIRATION_2100 = 4_102_444_800_000_000  # Absolute Unix microseconds.
_ZONE = _U32.pack(65556) + b"\x01" * 32  # EdDSA type and fixed private fixture seed.
_RECORD_BYTES = 1 << (_RECORD.size + PAYLOAD_BYTES - 1).bit_length()
_READY_LABEL = b"benchmark-readiness"


def _frame(kind, body):
    return bytearray(HEADER.pack(HEADER.size + len(body), kind) + body)


class _Lookup:
    def __init__(self, label):
        self.scope = Scope(label, _ZONE)
        self.request = _frame(LOOKUP, _LOOKUP_FIELDS.pack(0, len(label) + 1, 0, 0, len(_ZONE))
                              + _ZONE + label + b"\0")
        self.no_record_size = HEADER.size + _LOOKUP_RESPONSE_FIELDS_SIZE + len(_ZONE) + len(label) + 1
        self.reply = memoryview(bytearray(self.no_record_size + _RECORD_BYTES))

    def read(self, peer, rid, deadline):
        _U32.pack_into(self.request, HEADER.size, rid)
        send(peer, self.request, deadline)
        read_exact(peer, self.reply[:HEADER.size], deadline)
        size, kind = HEADER.unpack_from(self.reply)
        if kind != LOOKUP_RESPONSE or not self.no_record_size <= size <= len(self.reply):
            raise ValueError("NAMESTORE LOOKUP did not return the expected response frame extent")
        read_exact(peer, self.reply[HEADER.size:size], deadline)
        response = lookup_response(self.reply[:size])
        if response.rid != rid or response.scope != self.scope:
            raise ValueError("NAMESTORE LOOKUP returned a different request, zone or label")
        return response


class _Exchange:
    def __init__(self, index):
        label = f"benchmark-{index:02x}".encode("ascii")
        label_wire = label + b"\0"
        self.lookup = _Lookup(label)
        # Store one private A record in an explicit single transaction. The
        # record's zero padding follows the GNUnet power-of-two rule for A.
        self.put = _frame(_STORE, _STORE_FIELDS.pack(0, 0, 1, 1, len(_ZONE)) + _ZONE
                          + _SET_FIELDS.pack(len(label_wire), _RECORD_BYTES, 1, 0) + label_wire
                          + _RECORD.pack(_EXPIRATION_2100, PAYLOAD_BYTES, PRIVATE, _A)
                          + bytes(_RECORD_BYTES - _RECORD.size))
        value_offset = len(self.put) - _RECORD_BYTES + _RECORD.size
        self.value = memoryview(self.put)[value_offset:value_offset + PAYLOAD_BYTES]
        self.store_reply = memoryview(bytearray(HEADER.size + _STORE_RESULT_FIELDS.size))

    def run(self, peer, sequence, deadline):
        store_id = 2 * sequence - 1
        _U32.pack_into(self.put, HEADER.size, store_id)
        # Use 10/8 addresses and vary the value on every replacement so stale
        # rows cannot pass even when the previous write used the same label.
        _U32.pack_into(self.value, 0, 0x0A000000 | sequence)
        send(peer, self.put, deadline)
        read_exact(peer, self.store_reply[:HEADER.size], deadline)
        if HEADER.unpack_from(self.store_reply) != (len(self.store_reply), _STORE_RESULT):
            raise ValueError("NAMESTORE STORE did not return the expected result frame")
        read_exact(peer, self.store_reply[HEADER.size:], deadline)
        rid, result = _STORE_RESULT_FIELDS.unpack_from(self.store_reply, HEADER.size)
        if rid != store_id:
            raise ValueError(f"NAMESTORE STORE returned request ID {rid}, expected {store_id}")
        if result != _SUCCESS:
            raise ValueError(f"NAMESTORE STORE returned error {result}")

        response = self.lookup.read(peer, store_id + 1, deadline)
        if response.status != LookupStatus.FOUND or len(response.records) != 1:
            raise ValueError("NAMESTORE LOOKUP did not return one committed record")
        record, = response.records.entries
        if (record.expiration, record.flags, record.record_type, record.data) != (
                _EXPIRATION_2100, PRIVATE, _A, self.value):
            raise ValueError("NAMESTORE LOOKUP returned a different record")


def ready(peer, deadline):
    """Prove readiness without changing the database or timed worker labels."""
    reply = _Lookup(_READY_LABEL).read(peer, 0, deadline)
    if reply.status != LookupStatus.ABSENT or len(reply.records) != 0:
        raise ValueError("NAMESTORE readiness label was not absent")


def exercise(endpoint: Path, *, warmup: int, operations: int, concurrency: int,
             timeout: float, measurement=nullcontext) -> dict:
    """Measure checked STORE and LOOKUP exchanges, one label per worker."""
    report = _exercise(endpoint, make_exchange=lambda index: _Exchange(index).run, warmup=warmup,
                       operations=operations, concurrency=concurrency, timeout=timeout,
                       measurement=measurement, connector=connect)
    return {**report, "payload_bytes": PAYLOAD_BYTES}
