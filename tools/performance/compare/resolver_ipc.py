"""Verify IPv4 and IPv6 forward lookups over official RESOLVER IPC."""

from contextlib import nullcontext
import socket
from struct import Struct

from ipc_workload import HEADER, connect, exercise as exercise_ipc, read_exact, send


# In the official local IPC ABI the address family is host-specific, while
# the request ID is opaque and is echoed byte for byte.
_REQUEST, _RESPONSE = 4, 5
_FORWARD = 0
_REQUEST_PREFIX = Struct("!HHii")
_ID = Struct("=I")
_ID_OFFSET = _REQUEST_PREFIX.size
_RESPONSE_PREFIX_SIZE = HEADER.size + _ID.size
_END_HEADER = HEADER.pack(_RESPONSE_PREFIX_SIZE, _RESPONSE)


class Lookup:
    def __init__(self, alias, address):
        self.expected = address.packed
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        hostname = alias.encode("ascii") + b"\0"
        size = _REQUEST_PREFIX.size + _ID.size + len(hostname)
        self.request = bytearray(_REQUEST_PREFIX.pack(size, _REQUEST, _FORWARD, family)
                                 + bytes(_ID.size) + hostname)
        self.request_id = memoryview(self.request)[_ID_OFFSET:_ID_OFFSET + _ID.size]
        self.answer_header = HEADER.pack(_RESPONSE_PREFIX_SIZE + len(self.expected), _RESPONSE)
        self.header = memoryview(bytearray(HEADER.size))
        self.answer = memoryview(bytearray(_ID.size + len(self.expected)))
        self.answer_id, self.answer_address = self.answer[:_ID.size], self.answer[_ID.size:]

    def run(self, peer, sequence, deadline):
        _ID.pack_into(self.request, _ID_OFFSET, sequence)
        send(peer, self.request, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != self.answer_header:
            raise ValueError("RESOLVER lookup did not return the expected address frame")
        read_exact(peer, self.answer, deadline)
        if self.answer_id != self.request_id or self.answer_address != self.expected:
            raise ValueError("RESOLVER lookup returned an unexpected request ID or address")
        read_exact(peer, self.header, deadline)
        if self.header != _END_HEADER:
            raise ValueError("RESOLVER lookup did not end after one address")
        read_exact(peer, self.answer_id, deadline)
        if self.answer_id != self.request_id:
            raise ValueError("RESOLVER END returned an unexpected request ID")


class ForwardHosts:
    """Both families share the same connection, workload and validation."""

    def __init__(self, queries):
        self.queries = queries

    def ready(self, peer, deadline):
        for sequence, (alias, address) in enumerate(self.queries, 1):
            Lookup(alias, address).run(peer, sequence, deadline)

    def _worker(self, index):
        lookups = tuple(Lookup(alias, address).run for alias, address in self.queries)

        def exchange(peer, sequence, deadline):
            lookups[(sequence - 1 + index) % len(lookups)](peer, sequence, deadline)

        return exchange

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        return exercise_ipc(endpoint, make_exchange=self._worker, warmup=warmup,
                            operations=operations, concurrency=concurrency, timeout=timeout,
                            measurement=measurement, connector=connect)
