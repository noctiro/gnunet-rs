"""Verify signed NAMECACHE lookups and mutations over private IPC."""

from contextlib import nullcontext
from struct import Struct

from daemon_compare.gns_dht_wire import block
from ipc_workload import HEADER, MAX_CONCURRENCY, connect, exercise, read_exact, send


# Match gnunet_wire::official::namecache and the public NAMECACHE client API.
MAX_VALUE_SIZE = 63 * 1024
_LOOKUP, _LOOKUP_RESULT = 431, 432
_CACHE, _CACHE_RESULT = 433, 434
_DELETE, _DELETE_RESULT = 1850, 1851
_QUERY = Struct("!I64s")
_RID = Struct("!I")
_RESULT = Struct("!IQ")
_MUTATION_RESULT = Struct("!Ii")


class _Lookup:
    def __init__(self, query, expiration, expected):
        self.request = bytearray(HEADER.pack(HEADER.size + _QUERY.size, _LOOKUP) + _QUERY.pack(0, query))
        self.expected = expected
        self.expected_expiration = expiration
        self.reply = memoryview(bytearray(HEADER.size + _RESULT.size + len(expected)))
        self.header, self.body = self.reply[:HEADER.size], self.reply[HEADER.size:]
        self.answer = self.body[_RESULT.size:]

    def run(self, peer, rid, deadline):
        _RID.pack_into(self.request, HEADER.size, rid)
        send(peer, self.request, deadline)
        read_exact(peer, self.header, deadline)
        if HEADER.unpack(self.header) != (len(self.reply), _LOOKUP_RESULT):
            raise ValueError("NAMECACHE LOOKUP returned an unexpected response type or length")
        read_exact(peer, self.body, deadline)
        if _RESULT.unpack_from(self.body) != (rid, self.expected_expiration) or self.answer != self.expected:
            raise ValueError("NAMECACHE LOOKUP returned an unexpected request ID, expiration or block")


class WarmLookup:
    """Use one immutable signed fixture and separate reusable buffers per worker."""

    def __init__(self, expected: bytes):
        if len(expected) > MAX_VALUE_SIZE:
            raise ValueError("NAMECACHE fixture exceeds the public value limit")
        identity = block(expected)
        if not identity.expiration:
            raise ValueError("NAMECACHE hit fixture has zero expiration")
        self.identity = identity
        self.expected = expected

    def verify_miss(self, peer, deadline):
        _Lookup(self.identity.key, 0, b"").run(peer, 1, deadline)

    def verify_hit(self, peer, deadline):
        self._worker(0)(peer, 1, deadline)

    def _worker(self, _index):
        return _Lookup(self.identity.key, self.identity.expiration, self.expected).run

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        return {**exercise(endpoint, make_exchange=self._worker, warmup=warmup, operations=operations,
                           concurrency=concurrency, timeout=timeout, measurement=measurement, connector=connect),
                "block_bytes": len(self.expected)}


class _Mutation:
    def __init__(self, kind, response, request, operation):
        self.request = bytearray(HEADER.pack(HEADER.size + len(request), kind) + request)
        self.response = HEADER.pack(HEADER.size + _MUTATION_RESULT.size, response)
        self.header = memoryview(bytearray(HEADER.size))
        self.body = memoryview(bytearray(_MUTATION_RESULT.size))
        self.operation = operation

    def run(self, peer, rid, deadline):
        _RID.pack_into(self.request, HEADER.size, rid)
        send(peer, self.request, deadline)
        read_exact(peer, self.header, deadline)
        if self.header != self.response:
            raise ValueError(f"NAMECACHE {self.operation} returned an unexpected response type or length")
        read_exact(peer, self.body, deadline)
        if _MUTATION_RESULT.unpack(self.body) != (rid, 1):
            raise ValueError(f"NAMECACHE {self.operation} did not return success for request {rid}")


class _Cycle:
    def __init__(self, fixture):
        query = fixture.identity.key
        self.cache = _Mutation(_CACHE, _CACHE_RESULT, _RESULT.pack(0, 0) + fixture.expected, "CACHE")
        self.hit = _Lookup(query, fixture.identity.expiration, fixture.expected)
        self.delete = _Mutation(_DELETE, _DELETE_RESULT, _QUERY.pack(0, query), "DELETE")
        self.miss = _Lookup(query, 0, b"")

    def run(self, peer, sequence, deadline):
        rid = 4 * (sequence - 1) + 1
        self.cache.run(peer, rid, deadline)
        self.hit.run(peer, rid + 1, deadline)
        self.delete.run(peer, rid + 2, deadline)
        self.miss.run(peer, rid + 3, deadline)


class MutationCycle:
    """Keep one signed key per worker and count only fully verified cycles."""

    def __init__(self, blocks):
        if not 1 <= len(blocks) <= MAX_CONCURRENCY:
            raise ValueError(f"NAMECACHE cycle requires 1..{MAX_CONCURRENCY} signed blocks")
        self.lookups = tuple(WarmLookup(raw) for raw in blocks)
        if len({lookup.identity.key for lookup in self.lookups}) != len(self.lookups):
            raise ValueError("NAMECACHE cycle requires a distinct key for each worker")

    def ready(self, peer, deadline):
        self.lookups[0].verify_miss(peer, deadline)

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        if concurrency > len(self.lookups):
            raise ValueError("NAMECACHE cycle has fewer signed blocks than workers")
        return exercise(endpoint, make_exchange=lambda index: _Cycle(self.lookups[index]).run,
                        warmup=warmup, operations=operations, concurrency=concurrency,
                        timeout=timeout, measurement=measurement, connector=connect)
