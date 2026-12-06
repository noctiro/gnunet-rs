"""Verify bidirectional application delivery over private CADET loopback channels."""

from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from hashlib import sha512
from pathlib import Path
from socket import socket
from struct import Struct

from ipc_workload import HEADER, ReadinessPending, connect, exercise as _exercise, read_exact, send


DEFAULT_PAYLOAD_BYTES = 32
# Rust defaults to 16 application clients. Leave room for both the readiness
# probe and the preceding serial pair to retire before the concurrent case.
MAX_WORKERS = (16 - 4) // 2
_SEQUENCE = Struct("!Q")
MIN_PAYLOAD_BYTES = _SEQUENCE.size
# The pinned public CADET limit includes the nested application frame header.
MAX_PAYLOAD_BYTES = 63 * 1024 - 164 - HEADER.size

# Layouts follow crates/gnunet-wire/src/official/cadet.rs and upstream cadet.h.
_DATA, _ACK, _PORT_OPEN, _PORT_CLOSE, _CREATE, _DESTROY = range(1020, 1026)
_OUTGOING = 0x8000_0000
_CHANNEL = Struct("!I")
_CREATE_FIELDS = Struct("!I32s64sI")
_DATA_FIELDS = Struct("!II")
_OPTIONS, _PRIORITY = 0, 0  # Public API defaults for an ordinary local channel.
_MAX_CREDIT = 4  # C own-peer window and Rust's maximum configured window.
_REQUEST_TYPE, _REPLY_TYPE = 60_016, 60_017  # Private test application types.


def _frame(kind, body):
    return HEADER.pack(HEADER.size + len(body), kind) + body


@dataclass(frozen=True)
class _Clients:
    source: socket
    listener: socket

    def shutdown(self, how):
        for peer in (self.source, self.listener):
            with suppress(OSError):
                peer.shutdown(how)


class _End:
    def __init__(self, kind, tail):
        self.channel = None
        self.credit = 0
        message_size = HEADER.size + _SEQUENCE.size + len(tail)
        self.packet = bytearray(_frame(_DATA, bytes(_DATA_FIELDS.size)
                                       + HEADER.pack(message_size, kind) + bytes(_SEQUENCE.size) + tail))
        self.message = memoryview(self.packet)[HEADER.size + _DATA_FIELDS.size:]

    def packet_for(self, sequence):
        _SEQUENCE.pack_into(self.message, HEADER.size, sequence)
        return self.packet

    def bind(self, channel):
        self.channel = channel
        _DATA_FIELDS.pack_into(self.packet, HEADER.size, channel, _PRIORITY)
        self.receive_done = _frame(_ACK, _CHANNEL.pack(channel))


class _Pair:
    """Two channel ends with separate send credit and caller-owned byte storage."""

    def __init__(self, identity, port, tail):
        self.identity, self.port = identity, port
        self.source, self.listener = _End(_REQUEST_TYPE, tail), _End(_REPLY_TYPE, tail)
        self.source.bind(_OUTGOING)
        self.header = memoryview(bytearray(HEADER.size))
        self.inbound = memoryview(bytearray(max(len(self.source.packet) - HEADER.size, _CREATE_FIELDS.size)))

    def _receive(self, clients, peer, deadline, expected, until_credit=None):
        while True:
            read_exact(peer, self.header, deadline)
            length, kind = HEADER.unpack(self.header)
            size = length - HEADER.size
            if not 0 <= size <= len(self.inbound):
                raise ValueError("CADET response frame exceeds the workload's checked bounds")
            body = self.inbound[:size]
            read_exact(peer, body, deadline)
            if kind == _ACK:
                if size != _CHANNEL.size:
                    raise ValueError("CADET returned a malformed local send credit")
                channel = _CHANNEL.unpack(body)[0]
                if peer is clients.source and channel == self.source.channel:
                    end = self.source
                elif peer is clients.listener and channel == self.listener.channel:
                    end = self.listener
                else:
                    raise ValueError("CADET returned credit for a different channel or client")
                if end.credit == _MAX_CREDIT:
                    raise ValueError("CADET exceeded the local channel credit window")
                end.credit += 1
                if end is until_credit:
                    return body
            elif kind == expected:
                return body
            else:
                raise ValueError(f"CADET returned unexpected local frame type {kind}; expected {expected}")

    def prepare(self, clients, deadline):
        send(clients.listener, _frame(_PORT_OPEN, self.port), deadline)
        send(clients.source, _frame(_CREATE, _CREATE_FIELDS.pack(_OUTGOING, self.identity, self.port, _OPTIONS)),
             deadline)
        body = self._receive(clients, clients.listener, deadline, _CREATE)
        if len(body) != _CREATE_FIELDS.size:
            raise ValueError("CADET returned an invalid channel creation length")
        channel, identity, port, options = _CREATE_FIELDS.unpack(body)
        if channel >= _OUTGOING or identity != self.identity or port != self.port or options != _OPTIONS:
            raise ValueError("CADET returned unexpected incoming channel metadata")
        self.listener.bind(channel)

    def _deliver(self, clients, sender, receiver, from_peer, to_peer, sequence, deadline):
        if sender.credit == 0:
            self._receive(clients, from_peer, deadline, _ACK, until_credit=sender)
        sender.credit -= 1
        send(from_peer, sender.packet_for(sequence), deadline)
        data = self._receive(clients, to_peer, deadline, _DATA)
        if (len(data) != _DATA_FIELDS.size + len(sender.message)
                or _DATA_FIELDS.unpack_from(data) != (receiver.channel, _PRIORITY)
                or data[_DATA_FIELDS.size:] != sender.message):
            raise ValueError("CADET returned an unexpected channel, priority or application message")
        send(to_peer, receiver.receive_done, deadline)

    def exchange(self, clients, sequence, deadline):
        self._deliver(clients, self.source, self.listener, clients.source, clients.listener, sequence, deadline)
        self._deliver(clients, self.listener, self.source, clients.listener, clients.source, sequence, deadline)

    def retire(self, clients, deadline):
        send(clients.source, _frame(_DESTROY, _CHANNEL.pack(self.source.channel)), deadline)
        destroyed = self._receive(clients, clients.listener, deadline, _DESTROY)
        if destroyed != _CHANNEL.pack(self.listener.channel):
            raise ValueError("CADET did not retire the original incoming channel")
        send(clients.listener, _frame(_PORT_CLOSE, self.port), deadline)


class LocalChannels:
    """Use one persistent own-peer channel and distinct port per load worker."""

    def __init__(self, identity: bytes, payload_bytes: int = DEFAULT_PAYLOAD_BYTES):
        if not isinstance(identity, bytes) or len(identity) != 32 or not any(identity):
            raise ValueError("CADET requires a nonzero 32-byte expected peer identity")
        if type(payload_bytes) is not int or not MIN_PAYLOAD_BYTES <= payload_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError(f"CADET payload must be in {MIN_PAYLOAD_BYTES}..{MAX_PAYLOAD_BYTES} bytes")
        self.identity = identity
        self.tail = bytes(index % 256 for index in range(payload_bytes - _SEQUENCE.size))

    def _pair(self, group, index):
        port = sha512(f"gnunet-rs benchmark local CADET port {group}:{index}".encode("ascii")).digest()
        return _Pair(self.identity, port, self.tail)

    def ready(self, peer: socket, deadline: float):
        # Before PILS has supplied the own identity, C may already accept the
        # connection but drops a port request. Use the same MQ for PORT_OPEN
        # and CREATE so C never handles CREATE before that registration check.
        pair = self._pair("startup", 0)
        clients = _Clients(peer, peer)
        try:
            pair.prepare(clients, deadline)
        except ConnectionError as error:
            raise ReadinessPending("CADET closed the startup connection before channel admission") from error
        pair.exchange(clients, 1, deadline)
        pair.retire(clients, deadline)

    def exercise(self, endpoint: Path, *, warmup: int, operations: int, concurrency: int,
                 timeout: float, measurement=nullcontext) -> dict:
        if type(concurrency) is not int or not 1 <= concurrency <= MAX_WORKERS:
            raise ValueError(f"CADET requires between 1 and {MAX_WORKERS} workers")
        pairs = tuple(self._pair(concurrency, index) for index in range(concurrency))
        pending = iter(pairs)

        @contextmanager
        def open_pair(path, deadline):
            pair = next(pending)
            with ExitStack() as stack:
                clients = _Clients(*(stack.enter_context(connect(path, deadline)) for _ in range(2)))
                yield clients
                pair.retire(clients, deadline)

        result = _exercise(endpoint, make_exchange=lambda index: pairs[index].exchange,
                           prepare=lambda peers, index, deadline: pairs[index].prepare(peers, deadline),
                           warmup=warmup, operations=operations, concurrency=concurrency, timeout=timeout,
                           measurement=measurement, connector=open_pair)
        payload_bytes = _SEQUENCE.size + len(self.tail)
        return {**result, "payload_bytes": payload_bytes,
                "verified_payload_bytes_per_second": result["operations_per_second"] * 2 * payload_bytes}
