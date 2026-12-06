"""Verify local CORE reservations and self-delivery over official IPC."""

from contextlib import nullcontext
from pathlib import Path
from socket import socket
from struct import Struct

from ipc_workload import HEADER, connect, exercise as _exercise, read_exact, send


DEFAULT_PAYLOAD_BYTES = 32
MAX_PAYLOAD_BYTES = 32 * 1024

# Layouts follow crates/gnunet-wire/src/official/core.rs and upstream core.h.
_INIT, _INIT_REPLY, _INBOUND, _SEND_REQUEST, _SEND_READY, _SEND = 64, 65, 70, 74, 75, 76
_PEER_BYTES = 32
_INIT_OPTIONS = Struct("!IH")
_IDENTITY_REPLY = Struct("!I32s4x")  # Peer class is a native enum32, irrelevant to self-delivery.
_INIT_REPLY_HEADER = HEADER.pack(HEADER.size + _IDENTITY_REPLY.size, _INIT_REPLY)
_TRANSMIT = Struct("!IQ32s")
_RESERVATION = Struct("!HH")
_REQUEST = Struct("!IHH")
_REQUEST_ID = Struct("!H")
_SEQUENCE = Struct("!Q")
MIN_PAYLOAD_BYTES = _SEQUENCE.size

_FIRST_TEST_TYPE = 60_000  # Unassigned in the pinned registry; used only in isolated CORE.
_BEST_EFFORT = 1
_NO_DEADLINE = 0  # The official C CORE API leaves this field at zero.


class _Client:
    """Reuse one request and one receive buffer per persistent CORE session."""

    def __init__(self, identity, kind, tail):
        self.identity = identity
        self.header = memoryview(bytearray(HEADER.size))
        self.init = HEADER.pack(HEADER.size + _INIT_OPTIONS.size, _INIT) + _INIT_OPTIONS.pack(0, kind)

        transmit = _TRANSMIT.pack(_BEST_EFFORT, _NO_DEADLINE, identity)
        self.nested_size = HEADER.size + _SEQUENCE.size + len(tail)
        request_size = HEADER.size + _TRANSMIT.size + _REQUEST.size
        self.request = bytearray(HEADER.pack(request_size, _SEND_REQUEST) + transmit
                                 + _REQUEST.pack(0, self.nested_size, 0))
        self.request_id_offset = request_size - _REQUEST_ID.size
        packet_size = HEADER.size + _TRANSMIT.size + self.nested_size
        self.packet = bytearray(HEADER.pack(packet_size, _SEND) + transmit
                                + HEADER.pack(self.nested_size, kind) + bytes(_SEQUENCE.size) + tail)
        self.nested = memoryview(self.packet)[HEADER.size + _TRANSMIT.size:]

        self.identity_reply = memoryview(bytearray(_IDENTITY_REPLY.size))
        self.ready_header = HEADER.pack(HEADER.size + _RESERVATION.size + _PEER_BYTES, _SEND_READY)
        self.reservation = memoryview(bytearray(_RESERVATION.size + _PEER_BYTES))
        self.reserved_peer = self.reservation[_RESERVATION.size:]
        self.inbound = memoryview(bytearray(_PEER_BYTES + self.nested_size))
        self.inbound_header = HEADER.pack(HEADER.size + len(self.inbound), _INBOUND)
        self.sender = self.inbound[:_PEER_BYTES]
        self.received = self.inbound[_PEER_BYTES:]

    def prepare(self, peer, deadline):
        send(peer, self.init, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != _INIT_REPLY_HEADER:
            raise ValueError("CORE did not return an exact INIT_REPLY frame")
        read_exact(peer, self.identity_reply, deadline)
        reserved, identity = _IDENTITY_REPLY.unpack(self.identity_reply)
        if reserved != 0 or identity != self.identity:
            raise ValueError("CORE INIT_REPLY returned unexpected identity or reserved field")

    def exchange(self, peer, sequence, deadline):
        # The wire request counter wraps at 16 bits. The full payload sequence
        # remains unique on this session and detects stale deliveries across wraps.
        request_id = sequence & 0xffff
        _REQUEST_ID.pack_into(self.request, self.request_id_offset, request_id)
        send(peer, self.request, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != self.ready_header:
            raise ValueError("CORE did not return an exact SEND_READY frame")
        read_exact(peer, self.reservation, deadline)
        size, granted_id = _RESERVATION.unpack_from(self.reservation)
        if size < self.nested_size or granted_id != request_id or self.reserved_peer != self.identity:
            raise ValueError("CORE SEND_READY returned unexpected reservation size, ID or peer")

        _SEQUENCE.pack_into(self.nested, HEADER.size, sequence)
        send(peer, self.packet, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != self.inbound_header:
            raise ValueError("CORE did not return the expected full NOTIFY_INBOUND frame")
        read_exact(peer, self.inbound, deadline)
        if self.sender != self.identity or self.received != self.nested:
            raise ValueError("CORE NOTIFY_INBOUND returned unexpected sender or message")


class SelfDelivery:
    """Send a sequenced application message to the same CORE identity."""

    def __init__(self, expected_identity: bytes, payload_bytes: int = DEFAULT_PAYLOAD_BYTES):
        if (not isinstance(expected_identity, bytes) or len(expected_identity) != _PEER_BYTES
                or not any(expected_identity)):
            raise ValueError("CORE requires a nonzero 32-byte expected peer identity")
        if type(payload_bytes) is not int or not MIN_PAYLOAD_BYTES <= payload_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError(f"CORE payload must be in {MIN_PAYLOAD_BYTES}..{MAX_PAYLOAD_BYTES} bytes")
        self.identity = expected_identity
        self.tail = bytes(index % 256 for index in range(payload_bytes - _SEQUENCE.size))

    def ready(self, peer: socket, deadline: float) -> None:
        client = _Client(self.identity, _FIRST_TEST_TYPE, self.tail)
        client.prepare(peer, deadline)
        client.exchange(peer, 1, deadline)

    def exercise(self, endpoint: Path, *, warmup: int, operations: int, concurrency: int,
                 timeout: float, measurement=nullcontext) -> dict:
        # Each worker subscribes to its own type, so it verifies only the
        # message it sent, even when several requests complete together.
        clients = []

        def make_exchange(index):
            client = _Client(self.identity, _FIRST_TEST_TYPE + 1 + index, self.tail)
            clients.append(client)
            return client.exchange

        def prepare(peer, index, deadline):
            clients[index].prepare(peer, deadline)

        result = _exercise(endpoint, make_exchange=make_exchange, prepare=prepare, warmup=warmup,
                           operations=operations, concurrency=concurrency, timeout=timeout,
                           measurement=measurement, connector=connect)
        payload_bytes = _SEQUENCE.size + len(self.tail)
        return {**result, "payload_bytes": payload_bytes,
                "verified_payload_bytes_per_second": result["operations_per_second"] * payload_bytes}
