"""Measure verified STATISTICS notifications to independent persistent clients."""

from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from socket import socket
from struct import Struct

from ipc_workload import HEADER, connect, exercise as run_workload, read_exact, send
from statistics_ipc import Counter


WATCHERS_PER_UPDATE = 4
CLIENT_BUDGET = 32
_CONNECTIONS_PER_WORKER = 1 + WATCHERS_PER_UPDATE
# Allow the previous serial group and the startup connection to drain.
MAX_WORKERS = (CLIENT_BUDGET - _CONNECTIONS_PER_WORKER - 1) // _CONNECTIONS_PER_WORKER
_FIRST_VALUE = 1
_WATCH_VALUE = 173
_FIELDS = Struct("!IIIQ")  # flags, connection-local subscription ID, reserved, value
_EXPECTED_HEADER = HEADER.pack(HEADER.size + _FIELDS.size, _WATCH_VALUE)


class Notice:
    def __init__(self):
        frame = memoryview(bytearray(HEADER.size + _FIELDS.size))
        self.header, self.body = frame[:HEADER.size], frame[HEADER.size:]

    def expect(self, peer, value, deadline):
        read_exact(peer, self.header, deadline)
        if self.header != _EXPECTED_HEADER:
            raise ValueError("STATISTICS WATCH did not return an exact WATCH_VALUE frame")
        read_exact(peer, self.body, deadline)
        # Each watcher has its own socket and exactly one subscription (WID 0).
        if _FIELDS.unpack(self.body) != (0, 0, 0, value):
            raise ValueError("STATISTICS WATCH returned unexpected flags, subscription ID or value")


@dataclass(frozen=True)
class Clients:
    setter: socket
    watchers: tuple[socket, ...]

    def shutdown(self, how):
        for peer in (self.setter, *self.watchers):
            with suppress(OSError):
                peer.shutdown(how)


@contextmanager
def clients(endpoint, deadline):
    with ExitStack() as stack:
        setter = stack.enter_context(connect(endpoint, deadline))
        watchers = tuple(stack.enter_context(connect(endpoint, deadline)) for _ in range(WATCHERS_PER_UPDATE))
        yield Clients(setter, watchers)


class Fanout:
    def __init__(self, name):
        self.counter = Counter(name)
        self.notice = Notice()

    def prepare(self, peers, deadline):
        # GET confirms that SET was applied before registration on any other
        # connection. Receive each initial nonzero value as a registration barrier.
        self.counter.roundtrip(peers.setter, _FIRST_VALUE, deadline)
        request = self.counter.watch_request()
        for watcher in peers.watchers:
            send(watcher, request, deadline)
        for watcher in peers.watchers:
            self.notice.expect(watcher, _FIRST_VALUE, deadline)

    def run(self, peers, sequence, deadline):
        value = _FIRST_VALUE + sequence
        self.counter.set(peers.setter, value, deadline)
        for watcher in peers.watchers:
            self.notice.expect(watcher, value, deadline)


def ready(peer, deadline):
    # Startup checks the actual subscription and delivery with the one
    # connection owned by the shared readiness probe.
    fanout = Fanout("watch-ready")
    clients = Clients(peer, (peer,))
    fanout.prepare(clients, deadline)
    fanout.run(clients, 1, deadline)


def exercise(endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
    if type(concurrency) is not int or not 1 <= concurrency <= MAX_WORKERS:
        raise ValueError(f"STATISTICS WATCH requires between 1 and {MAX_WORKERS} workers")
    workers = tuple(Fanout(f"watch-{index}") for index in range(concurrency))
    result = run_workload(
        endpoint, make_exchange=lambda index: workers[index].run,
        prepare=lambda peers, index, deadline: workers[index].prepare(peers, deadline),
        warmup=warmup, operations=operations, concurrency=concurrency, timeout=timeout,
        measurement=measurement, connector=clients,
    )
    return result | {
        "watchers_per_update": WATCHERS_PER_UPDATE,
        "verified_notifications": result["operations_completed"] * WATCHERS_PER_UPDATE,
        "verified_notifications_per_second": result["operations_per_second"] * WATCHERS_PER_UPDATE,
    }
