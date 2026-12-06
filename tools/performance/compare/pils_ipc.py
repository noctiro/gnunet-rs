"""Verify deterministic Ed25519 signatures over normal PILS IPC."""

from contextlib import nullcontext
from hashlib import sha512
from pathlib import Path
from struct import Struct
import time

from daemon_compare.base32 import encode
from ipc_workload import HEADER, connect, exercise as _exercise, read_exact, send


# Public fixture only. Never use the key for a network peer. The master is
# SHA-256("gnunet-rs benchmark PILS key (public fixture)"). Derive the active
# seed with HKDF-SHA256 using SHA-512(empty) as salt and the v0.29.1 label
# "gnunet-pils-ephemeral-peer-key" as info. The peer and vectors were computed
# independently of both benchmark actors with OpenSSL's pure Ed25519.
FIXTURE_MASTER_KEY = bytes.fromhex("6c0ab6e28b5077ba681ae62daeae1fa6c942ecc1c12660ce0da658ca2f9ed9a6")
IDENTITY = bytes.fromhex("fb03792a814d1a07290b4c6c35cdcaf67326d6fe64271125fb057a13a7febbce")
IDENTITY_LINE = encode(IDENTITY) + b"\n"
_VECTORS = (
    (b"PILS benchmark 0", bytes.fromhex("f15607837bf3ddb9d70b7afa117992fd5df73bbee15caacaaaca8ba2b4b59ebb1d"
                                      "bb0d6828601f32cb99911712943ef0ec4e88248643d7718be89de860895901")),
    (b"PILS benchmark 1", bytes.fromhex("73ade68c6fdbf6e5f9052c8abead0f6cb1259f974ec04f4a3d7533623f5e4fa50"
                                      "7536a77744dfd3e4937d643151e2b5f2fddf0e9ff3d8d84c98d58ba5b88c80a")),
)
PAYLOAD_BYTES = len(_VECTORS[0][0])

# Layouts match crates/gnunet-wire/src/official/{pils,hello}.rs and upstream
# src/service/pils/pils.h. Only the isolated, empty HELLO fits this layout.
_PEER_ID, _SIGN_REQUEST, _SIGN_RESULT = 1831, 1832, 1833
_PURPOSE_TEST = 0
_REQUEST_ID = Struct("!I")
_PURPOSE = Struct("!II")
_ANNOUNCEMENT = Struct("!64sI32s64sQ")
_HELLO_BYTES = Struct("!32s64sQ").size
_ANNOUNCEMENT_HEADER = HEADER.pack(HEADER.size + _ANNOUNCEMENT.size, _PEER_ID)
_ADDRESS_HASH = sha512(b"").digest()
_RESULT = Struct("!32s64sI")
_RESULT_HEADER = HEADER.pack(HEADER.size + _RESULT.size, _SIGN_RESULT)


class _Client:
    def __init__(self):
        self.header = memoryview(bytearray(HEADER.size))
        self.announcement = memoryview(bytearray(_ANNOUNCEMENT.size))
        self.result = memoryview(bytearray(_RESULT.size))
        self.requests = tuple(self._request(payload) for payload, _ in _VECTORS)

    @staticmethod
    def _request(payload):
        signed_bytes = _PURPOSE.size + len(payload)
        header = HEADER.pack(HEADER.size + _REQUEST_ID.size + signed_bytes, _SIGN_REQUEST)
        return bytearray(header + bytes(_REQUEST_ID.size) + _PURPOSE.pack(signed_bytes, _PURPOSE_TEST) + payload)

    def prepare(self, peer, deadline):
        read_exact(peer, self.header, deadline)
        if self.header != _ANNOUNCEMENT_HEADER:
            raise ValueError("PILS did not return the expected address-free PEER_ID frame")
        read_exact(peer, self.announcement, deadline)
        address_hash, block_bytes, identity, signature, expires_us = _ANNOUNCEMENT.unpack(self.announcement)
        # The subsequent signing reply proves possession of this pinned key.
        # The driver checks HELLO structure here; the public CLI verifies HELLO.
        if (address_hash != _ADDRESS_HASH or block_bytes != _HELLO_BYTES or identity != IDENTITY
                or not any(signature) or expires_us <= time.time_ns() // 1000):
            raise ValueError("PILS PEER_ID does not describe the expected private fixture")

    def exchange(self, peer, sequence, deadline):
        vector = (sequence - 1) % len(_VECTORS)
        request = self.requests[vector]
        _REQUEST_ID.pack_into(request, HEADER.size, sequence)
        send(peer, request, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != _RESULT_HEADER:
            raise ValueError("PILS did not return an exact SIGN_RESULT frame")
        read_exact(peer, self.result, deadline)
        identity, signature, request_id = _RESULT.unpack(self.result)
        if identity != IDENTITY or request_id != sequence or signature != _VECTORS[vector][1]:
            raise ValueError("PILS SIGN_RESULT returned an unexpected signer, request ID or signature")


def ready(peer, deadline):
    client = _Client()
    client.prepare(peer, deadline)
    client.exchange(peer, 1, deadline)


def exercise(endpoint: Path, *, warmup: int, operations: int, concurrency: int,
             timeout: float, measurement=nullcontext) -> dict:
    """Measure signed responses on persistent IPC; connection setup is untimed."""
    clients = []

    def make_exchange(_index):
        client = _Client()
        clients.append(client)
        return client.exchange

    def prepare(peer, index, deadline):
        clients[index].prepare(peer, deadline)

    result = _exercise(endpoint, make_exchange=make_exchange, prepare=prepare, warmup=warmup,
                       operations=operations, concurrency=concurrency, timeout=timeout,
                       measurement=measurement, connector=connect)
    return {**result, "payload_bytes": PAYLOAD_BYTES}
