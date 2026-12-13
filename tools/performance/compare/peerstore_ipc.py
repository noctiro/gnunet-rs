"""Verify SQLite PEERSTORE replacement and exact iteration over official IPC."""

from contextlib import nullcontext
from pathlib import Path
import socket
from struct import Struct

from ipc_workload import HEADER, connect, exercise as _exercise, read_exact, send


PAYLOAD_BYTES = 1024

# Official GNUnet message numbers and layouts, as in gnunet-wire's PEERSTORE codec.
_STORE, _ITERATE_START, _RECORD, _ITERATE_END, _STORE_RESULT, _ITERATE_NEXT = (
    820, 821, 822, 823, 827, 828,
)
_RECORD_FIELDS = Struct("!32sQII4H")
_ITERATE_FIELDS = Struct("!32sI4H")
_MONITOR_START, _MONITOR_SYNC = 824, 825
_MONITOR_FIELDS = Struct("!32sI4H")
_NEXT_FIELDS = Struct("!QI")
_RESULT_FIELDS = Struct("!Ii")
_REQUEST_ID = Struct("!I")
_STORE_ID_OFFSET = HEADER.size + Struct("!32sQ").size
_ITERATE_ID_OFFSET = HEADER.size + Struct("!32s").size
_NEXT_ID_OFFSET = HEADER.size + Struct("!Q").size
_MARKER = Struct("!II")

_SUBSYSTEM, _KEY = b"benchmark\0", b"replacement\0"
_STRINGS = _SUBSYSTEM + _KEY
_PAYLOAD_OFFSET = HEADER.size + _RECORD_FIELDS.size + len(_STRINGS)
_RECORD_SIZE = _PAYLOAD_OFFSET + PAYLOAD_BYTES
_RECORD_HEADER = HEADER.pack(_RECORD_SIZE, _RECORD)
_PAYLOAD_TAIL = bytes(i % 256 for i in range(PAYLOAD_BYTES - _MARKER.size))
_EXPIRATION_2100 = 4_102_444_800_000_000  # Absolute Unix microseconds.
_SUCCESS, _REPLACE = 1, 1


def _start(peer_id, key):
    selector = _ITERATE_FIELDS.pack(peer_id or b"", 0, int(peer_id is not None),
                                    len(_SUBSYSTEM), 0, len(key))
    return bytearray(HEADER.pack(HEADER.size + len(selector) + len(_SUBSYSTEM) + len(key), _ITERATE_START)
                     + selector + _SUBSYSTEM + key)


class _Reply:
    def __init__(self):
        self.header = memoryview(bytearray(HEADER.size))
        self.result = memoryview(bytearray(_RESULT_FIELDS.size))

    def check_result(self, peer, kind, rid, operation, deadline):
        read_exact(peer, self.header, deadline)
        if HEADER.unpack(self.header) != (HEADER.size + _RESULT_FIELDS.size, kind):
            raise ValueError(f"PEERSTORE {operation} did not return the expected result frame")
        read_exact(peer, self.result, deadline)
        reply_id, result = _RESULT_FIELDS.unpack(self.result)
        if reply_id != rid:
            raise ValueError(f"PEERSTORE {operation} returned request ID {reply_id}, expected {rid}")
        if result != _SUCCESS:
            raise ValueError(f"PEERSTORE {operation} returned status {result}, expected success")


def verify_empty(peer: socket.socket, deadline: float) -> None:
    """Confirm the private workload namespace is empty before the startup write."""
    send(peer, _start(None, b""), deadline)
    _Reply().check_result(peer, _ITERATE_END, 0, "empty iteration", deadline)


def monitor_empty(peer: socket.socket, deadline: float) -> None:
    """Watch the unused benchmark namespace from initial iteration through service exit."""
    selector = _MONITOR_FIELDS.pack(b"", 0, 0, 0, len(_SUBSYSTEM), 1)
    request = HEADER.pack(HEADER.size + len(selector) + len(_SUBSYSTEM), _MONITOR_START)
    send(peer, request + selector + _SUBSYSTEM, deadline)
    reply = bytearray(HEADER.size)
    read_exact(peer, memoryview(reply), deadline)
    if HEADER.unpack(reply) != (HEADER.size, _MONITOR_SYNC):
        raise ValueError("expected PEERSTORE MONITOR_SYNC for an empty namespace")


class _Exchange:
    def __init__(self, index, clients):
        self.clients = clients
        self.peer_id = (index + 1).to_bytes(32, "big")
        fields = _RECORD_FIELDS.pack(self.peer_id, _EXPIRATION_2100, 0, _REPLACE,
                                     len(_KEY), PAYLOAD_BYTES, len(_SUBSYSTEM), 0)
        self.store = bytearray(HEADER.pack(_RECORD_SIZE, _STORE) + fields + _STRINGS
                               + bytes(_MARKER.size) + _PAYLOAD_TAIL)
        self.store_tail = memoryview(self.store)[HEADER.size + _RECORD_FIELDS.size:]
        self.start = _start(self.peer_id, _KEY)
        self.next = bytearray(HEADER.pack(HEADER.size + _NEXT_FIELDS.size, _ITERATE_NEXT)
                              + _NEXT_FIELDS.pack(1, 0))
        self.reply = _Reply()
        self.record = memoryview(bytearray(_RECORD_SIZE - HEADER.size))
        self.record_tail = self.record[_RECORD_FIELDS.size:]

    def run(self, peer, sequence, deadline):
        store_id = 2 * sequence + 1
        iteration_id = store_id + 1
        _REQUEST_ID.pack_into(self.store, _STORE_ID_OFFSET, store_id)
        _MARKER.pack_into(self.store, _PAYLOAD_OFFSET, self.clients, sequence)
        send(peer, self.store, deadline)
        self.reply.check_result(peer, _STORE_RESULT, store_id, "STORE", deadline)

        _REQUEST_ID.pack_into(self.start, _ITERATE_ID_OFFSET, iteration_id)
        send(peer, self.start, deadline)
        read_exact(peer, self.reply.header, deadline)
        if self.reply.header != _RECORD_HEADER:
            raise ValueError("PEERSTORE keyed iteration did not return the expected RECORD frame")
        read_exact(peer, self.record, deadline)
        peer_id, expiry, rid, options, key_size, value_size, subsystem_size, _ = (
            _RECORD_FIELDS.unpack_from(self.record)
        )
        if ((peer_id, expiry, rid, options) != (self.peer_id, _EXPIRATION_2100, iteration_id, 0)
                or (key_size, value_size, subsystem_size) != (len(_KEY), PAYLOAD_BYTES, len(_SUBSYSTEM))):
            raise ValueError("PEERSTORE keyed iteration returned unexpected record metadata")
        if self.record_tail != self.store_tail:
            raise ValueError("PEERSTORE keyed iteration returned an unexpected namespace, key or payload")

        # START grants one record. Another credit proves there is no second value
        # for this key, and retires the iterator before this client starts again.
        _REQUEST_ID.pack_into(self.next, _NEXT_ID_OFFSET, iteration_id)
        send(peer, self.next, deadline)
        self.reply.check_result(peer, _ITERATE_END, iteration_id, "ITERATE_NEXT", deadline)


def roundtrip(peer: socket.socket, deadline: float) -> None:
    """Check one startup write and seed the first client's row."""
    _Exchange(0, 0).run(peer, 0, deadline)


def exercise(endpoint: Path, *, warmup: int, operations: int, concurrency: int,
             timeout: float, measurement=nullcontext) -> dict:
    """Measure checked STORE(REPLACE) and keyed iteration, one row per client."""
    result = _exercise(
        endpoint, make_exchange=lambda index: _Exchange(index, concurrency).run,
        warmup=warmup, operations=operations, concurrency=concurrency, timeout=timeout,
        measurement=measurement, connector=connect,
    )
    return {**result, "payload_bytes": PAYLOAD_BYTES}
