"""Verify private IDENTITY mutations and exact lookups over official IPC."""

from contextlib import nullcontext
from struct import Struct

from ipc_workload import HEADER, exercise as run_workload, read_exact, send


# gnunet-wire's official IDENTITY codec and the GNUnet error registry.
_START, _RESULT, _UPDATE, _CREATE, _DELETE, _LOOKUP = 624, 625, 626, 629, 631, 632
_SUCCESS, _NOT_FOUND = 0, 200
_KEY = Struct("!I24sII")
_EDDSA = 65556
_REQUEST_FIELDS = Struct("!HH")
_UPDATE_FIELDS = Struct("!HHHH")
_RESULT_FIELDS = Struct("!I")


def _frame(kind, body=b""):
    return HEADER.pack(HEADER.size + len(body), kind) + body


class _Exchange:
    def __init__(self, index):
        self.index = index
        self.name = f"bench-ego-{index:02d}\0".encode("ascii")
        self.lookup = _frame(_LOOKUP, self.name)
        self.delete = _frame(_DELETE, _REQUEST_FIELDS.pack(len(self.name), 0) + self.name)
        create_fields = _REQUEST_FIELDS.pack(len(self.name), _KEY.size)
        self.create = bytearray(_frame(_CREATE, create_fields + bytes(_KEY.size) + self.name))
        start = HEADER.size + len(create_fields)
        self.key = memoryview(self.create)[start:start + _KEY.size]
        self.header = memoryview(bytearray(HEADER.size))
        self.update = memoryview(bytearray(_UPDATE_FIELDS.size + len(self.name) + _KEY.size))

    def expect_result(self, peer, code, operation, deadline):
        read_exact(peer, self.header, deadline)
        if HEADER.unpack(self.header) != (HEADER.size + _RESULT_FIELDS.size, _RESULT):
            raise ValueError(f"IDENTITY {operation} did not return a result code")
        body = self.update[:_RESULT_FIELDS.size]
        read_exact(peer, body, deadline)
        if _RESULT_FIELDS.unpack(body) != (code,):
            raise ValueError(f"IDENTITY {operation} returned an unexpected status (expected {code})")

    def run(self, peer, sequence, deadline):
        # Public synthetic key bytes; no persisted key material enters the report.
        _KEY.pack_into(self.key, 0, _EDDSA, b"gnunet identity fixture", self.index, sequence)
        send(peer, self.create, deadline)
        self.expect_result(peer, _SUCCESS, "CREATE", deadline)

        send(peer, self.lookup, deadline)
        read_exact(peer, self.header, deadline)
        if HEADER.unpack(self.header) != (HEADER.size + len(self.update), _UPDATE):
            raise ValueError("IDENTITY LOOKUP did not return the expected ego frame")
        read_exact(peer, self.update, deadline)
        name_bytes, end, key_bytes, _ = _UPDATE_FIELDS.unpack_from(self.update)
        if ((name_bytes, end, key_bytes) != (len(self.name), 0, _KEY.size)
                or self.update[_UPDATE_FIELDS.size:_UPDATE_FIELDS.size + name_bytes] != self.name
                or self.update[-_KEY.size:] != self.key):
            raise ValueError("IDENTITY LOOKUP returned the wrong name or key")

        send(peer, self.delete, deadline)
        self.expect_result(peer, _SUCCESS, "DELETE", deadline)
        send(peer, self.lookup, deadline)
        self.expect_result(peer, _NOT_FOUND, "LOOKUP after DELETE", deadline)


def ready(peer, deadline):
    """Prove the private service accepts writes before sampling idle."""
    _Exchange(0).run(peer, 0, deadline)


def verify_empty(peer, deadline):
    """An inventory read after load must end without returning a retained ego."""
    send(peer, _frame(_START), deadline)
    header = memoryview(bytearray(HEADER.size))
    read_exact(peer, header, deadline)
    if HEADER.unpack(header) != (HEADER.size + _UPDATE_FIELDS.size, _UPDATE):
        raise ValueError("IDENTITY inventory did not end empty")
    body = memoryview(bytearray(_UPDATE_FIELDS.size))
    read_exact(peer, body, deadline)
    if _UPDATE_FIELDS.unpack(body)[:3] != (0, 1, 0):
        raise ValueError("IDENTITY inventory did not end empty")


def exercise(endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
    return run_workload(endpoint, make_exchange=lambda index: _Exchange(index).run,
                        warmup=warmup, operations=operations, concurrency=concurrency,
                        timeout=timeout, measurement=measurement)
