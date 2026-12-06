"""Shared bounded Unix IPC connections, workers and timing for service benchmarks."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, nullcontext, suppress
import errno
from itertools import chain
import math
from pathlib import Path
import socket
import struct
from threading import Barrier, BrokenBarrierError, Event, Lock
import time


MAX_OPERATIONS = 200_000
MAX_CONCURRENCY = 32
MAX_TIMEOUT = 300

HEADER = struct.Struct("!HH")
_STARTUP_ERRORS = {errno.ENOENT, errno.ECONNREFUSED}
STARTUP_RETRY_SECONDS = .001
_CANCEL_CONNECT_POLL_SECONDS = .05


class ReadinessPending(ConnectionError):
    """The service rejected a startup probe before admitting its operation."""


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if not math.isfinite(seconds) or seconds <= 0:
        raise TimeoutError("IPC workload deadline expired")
    return seconds


def _check_canceled(canceled):
    if canceled is not None and canceled.is_set():
        raise ConnectionAbortedError("IPC workload was canceled")


def connect(endpoint: Path, deadline: float, *, before_retry=None, canceled=None) -> socket.socket:
    """Connect to a private Unix socket, retrying only before it is ready."""
    while True:
        _check_canceled(canceled)
        timeout = remaining(deadline)
        if canceled is not None:
            # A socket still in connect does not have a stream to shut down.
            timeout = min(timeout, _CANCEL_CONNECT_POLL_SECONDS)
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(timeout)
            peer.connect(str(endpoint))
            return peer
        except BaseException as error:
            peer.close()
            if not isinstance(error, OSError) or not (
                    error.errno in _STARTUP_ERRORS
                    or (canceled is not None and
                        (isinstance(error, TimeoutError) or error.errno in (errno.EAGAIN, errno.EWOULDBLOCK)))):
                raise
            if before_retry is not None:
                before_retry()
            delay = min(STARTUP_RETRY_SECONDS, remaining(deadline))
            if canceled is None:
                time.sleep(delay)
            elif canceled.wait(delay):
                _check_canceled(canceled)


def send(peer, data, deadline):
    peer.settimeout(remaining(deadline))
    peer.sendall(data)


def read_exact(peer, view, deadline):
    while view:
        peer.settimeout(remaining(deadline))
        size = peer.recv_into(view)
        if size == 0:
            raise ConnectionError("IPC peer closed during response")
        if size == len(view):
            return
        view = view[size:]


def _count(total, concurrency, index):
    per_client, remainder = divmod(total, concurrency)
    return per_client + (index < remainder)


def _wait(gate, deadline):
    try:
        gate.wait(timeout=remaining(deadline))
    except BrokenBarrierError as error:
        raise TimeoutError("IPC workload workers did not start together") from error


def _rank(samples, percentile):
    return samples[(percentile * len(samples) + 99) // 100 - 1]


class _FreshConnections:
    """Workers close their own sockets; cancellation only interrupts active I/O."""

    def __init__(self, endpoint, connector, concurrency):
        self.endpoint, self.connector = endpoint, connector
        self.canceled = Event()
        self.lock = Lock()
        self.active = [None] * concurrency

    def exchange(self, index, execute):
        def run(_persistent, value, deadline):
            with self.connector(self.endpoint, deadline, canceled=self.canceled) as peer:
                with self.lock:
                    _check_canceled(self.canceled)
                    self.active[index] = peer
                try:
                    execute(peer, value, deadline)
                finally:
                    with self.lock:
                        self.active[index] = None

        return run

    def cancel(self):
        self.canceled.set()
        with self.lock:
            for peer in self.active:
                if peer is not None:
                    with suppress(OSError):
                        peer.shutdown(socket.SHUT_RDWR)


def exercise(endpoint: Path, *, make_exchange, warmup: int, operations: int, concurrency: int,
             timeout: float, measurement=nullcontext, connector=connect, prepare=None,
             fresh_connections=False) -> dict:
    """Measure verified exchanges across bounded concurrent clients.

    Each worker is given its own exchange from make_exchange(worker_index),
    a callable accepting the connected socket, sequence number and deadline.
    Optional prepare(peer, worker_index, deadline) runs once before warmup,
    including when there are no warmup exchanges. For one-shot protocols,
    fresh_connections includes opening and closing the client in each exchange
    and cannot be combined with prepare. Its connector accepts a cancellation
    event through the canceled keyword.

    The optional coordinator context covers the measured phase for resource
    observations. Its entry and exit are outside the throughput clock. Driver
    CPU counts measured exchange workers only, excluding resource observers
    and auxiliary responders.
    """
    if type(operations) is not int or not 1 <= operations <= MAX_OPERATIONS:
        raise ValueError(f"operations must be in 1..{MAX_OPERATIONS}")
    if type(warmup) is not int or not 0 <= warmup <= MAX_OPERATIONS:
        raise ValueError(f"warmup must be in 0..{MAX_OPERATIONS}")
    if type(concurrency) is not int or not 1 <= concurrency <= min(operations, MAX_CONCURRENCY):
        raise ValueError(f"concurrency must be in 1..{MAX_CONCURRENCY} and at most operations")
    if type(timeout) not in (int, float) or not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be positive and at most {MAX_TIMEOUT} seconds")
    if fresh_connections and prepare is not None:
        raise ValueError("per-worker preparation requires persistent connections")

    deadline = time.monotonic() + timeout
    warm_counts = [_count(warmup, concurrency, index) for index in range(concurrency)]
    samples = [[0] * _count(operations, concurrency, index) for index in range(concurrency)]
    exchanges = [make_exchange(index) for index in range(concurrency)]
    started = 0

    def start_clock():
        nonlocal started
        started = time.perf_counter_ns()

    ready = Barrier(concurrency + 1)
    start = Barrier(concurrency + 1, action=start_clock)
    fresh = _FreshConnections(endpoint, connector, concurrency) if fresh_connections else None
    if fresh is not None:
        exchanges = [fresh.exchange(index, exchange) for index, exchange in enumerate(exchanges)]

    def warm_worker(index):
        peer, exchange = peers[index], exchanges[index]
        if prepare is not None:
            prepare(peer, index, deadline)
        for value in range(1, warm_counts[index] + 1):
            exchange(peer, value, deadline)

    def measured_worker(index):
        peer, exchange, latencies = peers[index], exchanges[index], samples[index]
        first_value = warm_counts[index] + 1
        _wait(ready, deadline)
        _wait(start, deadline)
        cpu_started = time.thread_time_ns()
        for slot in range(len(latencies)):
            before = time.perf_counter_ns()
            exchange(peer, first_value + slot, deadline)
            finished = time.perf_counter_ns()
            latencies[slot] = finished - before
        return finished, time.thread_time_ns() - cpu_started

    with ExitStack() as stack:
        peers = ([None] * concurrency if fresh_connections else
                 [stack.enter_context(connector(endpoint, deadline)) for _ in range(concurrency)])
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=concurrency))
        try:
            warm_futures = [pool.submit(warm_worker, index) for index in range(concurrency)]
            for future in as_completed(warm_futures, timeout=remaining(deadline)):
                future.result()
            measured = [pool.submit(measured_worker, index) for index in range(concurrency)]
            _wait(ready, deadline)
            with measurement():
                _wait(start, deadline)
                endpoints = [future.result() for future in as_completed(measured, timeout=remaining(deadline))]
                elapsed = max(finished for finished, _ in endpoints) - started
                driver_cpu = sum(cpu for _, cpu in endpoints)
        except BaseException:
            if fresh is not None:
                fresh.cancel()
            ready.abort()
            start.abort()
            for peer in peers:
                if peer is not None:
                    with suppress(OSError):
                        peer.shutdown(socket.SHUT_RDWR)
            raise

    values = sorted(chain.from_iterable(samples))
    return {
        "warmup_completed": warmup,
        "operations_completed": operations,
        "concurrency": concurrency,
        "elapsed_ns": elapsed,
        "driver_cpu_ns": driver_cpu,
        "operations_per_second": operations * 1e9 / elapsed,
        "p50_ns": _rank(values, 50),
        "p95_ns": _rank(values, 95),
        "p99_ns": _rank(values, 99),
    }
