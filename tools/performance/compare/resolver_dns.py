"""Exercise RESOLVER cache misses against one pinned loopback DNS endpoint."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from ipaddress import ip_address
import socket
from struct import pack
from threading import Event, Lock, Thread

from daemon_compare.dns_fixture import MAX_QUERY_BYTES, NAMESERVER, answer_one, dns_name, question_bytes, require_private_dns

from ipc_workload import MAX_CONCURRENCY, connect, exercise as exercise_ipc
from resolver_ipc import Lookup


_ANSWERS = ((1, ip_address("192.0.2.9")), (28, ip_address("2001:db8::9")))


@dataclass
class _Pending:
    data: bytes
    replies: int = 0


class _Authority:
    """Only answer a registered IPC lookup; retain at most one per client."""

    def __init__(self, udp):
        self._udp = udp
        self._waiting = {}
        self._next = 0
        self._lock = Lock()
        self._stop = Event()
        self._error = None
        self._replies = 0

    def check(self):
        if self._error is not None:
            raise ValueError(f"private DNS responder failed: {self._error}") from self._error

    @property
    def replies(self):
        with self._lock:
            self.check()
            return self._replies

    @contextmanager
    def query(self, index):
        kind, address = _ANSWERS[index]
        pending = _Pending(address.packed)
        with self._lock:
            self.check()
            if len(self._waiting) >= MAX_CONCURRENCY:
                raise ValueError("too many outstanding private DNS queries")
            self._next += 1
            # Unique across readiness, warmup, clients and successive actors.
            name = f"lookup-{self._next:08x}.resolver.test"
            question = dns_name(name) + pack("!HH", kind, 1)
            self._waiting[question] = pending
        try:
            yield name, address
            with self._lock:
                self.check()
                if not pending.replies:
                    raise ValueError("RESOLVER completed without a matching UDP DNS exchange")
        finally:
            with self._lock:
                del self._waiting[question]

    def respond(self, packet, peer):
        if peer[0] != NAMESERVER:
            raise ValueError("private DNS query did not arrive over loopback")
        question = question_bytes(packet)
        with self._lock:
            pending = self._waiting.get(question)
            if pending is None:
                raise ValueError("unexpected or late private DNS question")
            answer = answer_one(packet, question, pending.data)
            if self._udp.sendto(answer, peer) != len(answer):
                raise OSError("incomplete private DNS datagram")
            pending.replies += 1
            self._replies += 1

    def _serve(self):
        try:
            while not self._stop.is_set():
                try:
                    packet, peer = self._udp.recvfrom(MAX_QUERY_BYTES + 1)
                except socket.timeout:
                    continue
                self.respond(packet, peer)
        except Exception as error:
            with self._lock:
                self._error = error

    @contextmanager
    def running(self):
        worker = Thread(target=self._serve, name="benchmark-dns")
        worker.start()
        try:
            yield self
        except Exception:
            self.check()
            raise
        finally:
            self._stop.set()
            worker.join()
        self.check()


class ForwardDns:
    """Verify one A or AAAA answer and END for every cache miss."""

    def __init__(self, authority):
        self._authority = authority

    @classmethod
    @contextmanager
    def serve(cls):
        # Keep the network precondition adjacent to the bind on port 53.
        require_private_dns()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(.05)
            udp.bind((NAMESERVER, 53))
            with _Authority(udp).running() as authority:
                yield cls(authority)

    def _exchange(self, peer, sequence, deadline, index):
        with self._authority.query(index) as (name, address):
            Lookup(name, address).run(peer, sequence, deadline)

    def ready(self, peer, deadline):
        for index in range(len(_ANSWERS)):
            self._exchange(peer, index + 1, deadline, index)

    def _worker(self, worker):
        def exchange(peer, sequence, deadline):
            self._exchange(peer, sequence, deadline, (sequence - 1 + worker) % len(_ANSWERS))

        return exchange

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        before = self._authority.replies
        answers = {}

        @contextmanager
        def measured():
            with measurement():
                warmed = self._authority.replies
                yield
                answers.update(warmup=warmed - before, measured=self._authority.replies - warmed)

        report = exercise_ipc(endpoint, make_exchange=self._worker, warmup=warmup,
                              operations=operations, concurrency=concurrency, timeout=timeout,
                              measurement=measured, connector=connect)
        report["udp_answers"] = answers
        return report
