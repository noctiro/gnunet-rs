"""Common STATISTICS counter requests and the SET/GET workload."""

from contextlib import nullcontext
from pathlib import Path
import socket
import struct

from ipc_workload import (
    HEADER, MAX_CONCURRENCY, MAX_OPERATIONS, MAX_TIMEOUT, connect,
    exercise as _exercise, read_exact, send,
)


SUBSYSTEM = "gnunet-perf-compare"
COUNTER = "counter"

# The layout mirrors crates/gnunet-wire/src/official/statistics.rs.
_SET, _GET, _VALUE, _END, _WATCH = 168, 169, 170, 171, 172
_FIELDS = struct.Struct("!IQ")
_END_HEADER = HEADER.pack(HEADER.size, _END)
_PERSIST_BIT = 1 << 31


class Counter:
    """One worker's reusable counter requests and GET reply buffers."""

    def __init__(self, counter):
        self.names = f"{SUBSYSTEM}\0{counter}\0".encode("ascii")
        value_size = HEADER.size + _FIELDS.size + len(self.names)
        self.value_header = HEADER.pack(value_size, _VALUE)
        self.request = bytearray(
            HEADER.pack(value_size, _SET) + _FIELDS.pack(0, 0) + self.names
            + self._selector(_GET)
        )
        self.set_request = memoryview(self.request)[:value_size]
        self.header = memoryview(bytearray(HEADER.size))
        self.result = memoryview(bytearray(_FIELDS.size + len(self.names)))
        self.result_names = self.result[_FIELDS.size:]

    def _selector(self, kind):
        return HEADER.pack(HEADER.size + len(self.names), kind) + self.names

    def watch_request(self):
        return self._selector(_WATCH)

    def set(self, peer, value, deadline):
        _FIELDS.pack_into(self.set_request, HEADER.size, 0, value)
        send(peer, self.set_request, deadline)

    def roundtrip(self, peer, value, deadline):
        # Zero flags select an absolute, nonpersistent write.
        _FIELDS.pack_into(self.request, HEADER.size, 0, value)
        send(peer, self.request, deadline)

        read_exact(peer, self.header, deadline)
        if self.header != self.value_header:
            raise ValueError("STATISTICS GET did not start with one expected VALUE frame")
        read_exact(peer, self.result, deadline)
        uid, actual = _FIELDS.unpack_from(self.result)
        if uid & _PERSIST_BIT or actual != value or self.result_names != self.names:
            raise ValueError("STATISTICS GET returned unexpected flags, value or names")
        read_exact(peer, self.header, deadline)
        if self.header != _END_HEADER:
            raise ValueError("STATISTICS GET did not end with an exact header-only END")


def roundtrip(peer: socket.socket, value: int, deadline: float) -> None:
    """Set and read back the counter shared with the CLI workload."""
    Counter(COUNTER).roundtrip(peer, value, deadline)


def exercise(endpoint: Path, *, warmup: int, operations: int, concurrency: int,
             timeout: float, measurement=nullcontext, fresh_connections=False, sequence_offset=0) -> dict:
    """Measure SET + GET pairs over persistent or per-operation connections."""
    def exchange(index):
        roundtrip = Counter(f"{COUNTER}-{index}").roundtrip
        if not sequence_offset:
            return roundtrip
        return lambda peer, value, deadline: roundtrip(peer, sequence_offset + value, deadline)

    return _exercise(
        endpoint, make_exchange=exchange,
        warmup=warmup, operations=operations, concurrency=concurrency, timeout=timeout,
        measurement=measurement, connector=connect, fresh_connections=fresh_connections,
    )
