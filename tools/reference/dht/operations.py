"""Observe operations across local IPC and peer routing."""
from dataclasses import dataclass
from enum import Enum
import secrets

from daemon_compare.dht_contract import get_arguments, put_arguments, test_get_line, test_result
from daemon_compare.dht_observations import test_block_line
from dht.node import new_key

MONITORED_MISS_ATTEMPTS = 5


class Visibility(Enum):
    LOCAL = "local-test-block"
    ISOLATED = "isolated-cache-miss"
    REMOTE = "remote-test-block"


@dataclass(frozen=True)
class Block:
    key: str
    data: str

    @classmethod
    def fresh(cls):
        return cls(new_key(), secrets.token_hex(16))

    def put(self, node, replicas=2):
        logs = node.harness.command_logs("put", [*node.argv("put"), *put_arguments(self.key, self.data, replicas)])
        return logs.stdout.name

    def result(self):
        return test_result(self.data)

    def monitor_line(self, label):
        return test_block_line(label, self.key, self.data)

    def expect(self, node, visibility: Visibility):
        self.observe(node, visibility.value, present=visibility is not Visibility.ISOLATED)

    def observe(self, node, name, *, present) -> tuple[int, str]:
        # PUT only confirms the local IPC write. Give each receiving cache a
        # bounded opportunity to show the value; reject unexpected output.
        expected = self.result() if present else b""
        for attempt in range(1, 6 if present else 2):
            stdout = lookup_stdout(node, self.key)
            actual = stdout.read_bytes()
            if actual or not present:
                node.harness.check(name, actual == expected, {"key": self.key, "stdout": stdout.name})
                return attempt, stdout.name
        raise TimeoutError("DHT GET did not return the peer's TEST block")


def lookup_stdout(node, key):
    return node.harness.command_logs("get", [*node.argv("client"), *get_arguments(key)], timeout=5).stdout


def monitored_miss(sender, receiver, monitor, query, *, miss="empty-query", observed="observed-get",
                   lookup=lookup_stdout):
    """Observe the exact GET at the receiver as well as empty client output."""
    for attempt in range(1, MONITORED_MISS_ATTEMPTS + 1):
        stdout = lookup(sender, query)
        sender.harness.check(miss, not stdout.read_bytes(), {"key": query, "stdout": stdout.name})
        try:
            receiver.harness.watch_line(monitor, observed, test_get_line(0, query), timeout=.5)
            return attempt
        except TimeoutError:
            if attempt == MONITORED_MISS_ATTEMPTS:
                raise


def monitored_put(sender, receiver, monitor, query, block, *, replicas=2) -> tuple[int, str]:
    """Establish subscription by a real GET, then verify the following PUT."""
    attempt = monitored_miss(sender, receiver, monitor, query)
    stdout = block.put(sender, replicas)
    for index in range(1, attempt + 1):
        put = block.monitor_line(f"PUT {index}")
        choices = (put, test_get_line(index, query)) if index < attempt else (put,)
        observed = receiver.harness.watch_choice(monitor, "monitor-notification", choices)
        if observed == put:
            break
    receiver.harness.check("observed-put", observed == put, {"actual_line": observed, "expected": put})
    return index + 1, stdout


def local_operations(node):
    node.hello()
    key = "KSS" + new_key()[3:]
    # This write completes locally. The empty monitored GET must still miss.
    Block(key, "outside-limit").put(node, 17)
    block = Block(key, secrets.token_hex(16))
    with node.monitor() as monitor:
        next_index, _ = monitored_put(node, node, monitor, key, block, replicas=16)
        # The public raw-key parser maps the Kelvin sign and sharp S to KSS.
        stdout = lookup_stdout(node, "Kß" + key[3:])
        node.harness.check("cached-test-block", stdout.read_bytes() == block.result())
        node.harness.watch_line(monitor, "cached-get", test_get_line(next_index, key))


def peer_operations(initiator, advertised):
    hello = advertised.hello(ipv4_endpoint=True)
    other = initiator.hello()
    advertised.harness.check("distinct-peer-identities", hello.identity != other.identity)

    a, b = Block.fresh(), Block.fresh()
    for block, owner, remote in ((a, initiator, advertised), (b, advertised, initiator)):
        block.put(owner)
        block.expect(owner, Visibility.LOCAL)
        block.expect(remote, Visibility.ISOLATED)

    # C's DHTU-IP interface list is not contributed to PILS. Use the intact
    # signed Rust URL and let the first C datagram establish the return route.
    initiator.harness.command("offer-peer-hello", [*initiator.argv("hello"), hello.url])
    for block, remote in ((b, initiator), (a, advertised)):
        block.expect(remote, Visibility.REMOTE)


def observe_after_gets(node, monitor, name, expected, skip_keys, max_skips):
    """Require one exact notification, allowing GETs already issued by the test."""
    for index in range(1, max_skips + 2):
        line = expected(index)
        choices = (line, *(test_get_line(index, key) for key in skip_keys)) if index <= max_skips else (line,)
        observed = node.harness.watch_choice(monitor, "peer-result-monitor-notification", choices)
        if observed == line:
            node.harness.check(name, True, {"line": observed})
            return


def peer_lookup_after_restart(initiator, advertised, publisher, requester, restart):
    block = Block.fresh()
    before = requester.hello(ipv4_endpoint=requester is advertised)
    # An observed peer PUT has left the publisher's queue. Restarting only its
    # original recipient removes that copy while leaving the source cache live.
    with requester.monitor() as warm_monitor:
        _, put = monitored_put(publisher, requester, warm_monitor, new_key(), block)
    block.observe(publisher, "peer-result-source-cache", present=True)
    with publisher.monitor() as source_monitor:
        source_marker = new_key()
        source_attempts = monitored_miss(publisher, publisher, source_monitor, source_marker)
        restart()
        restarted = requester.hello(ipv4_endpoint=requester is advertised)
        requester.harness.check("peer-result-same-requester", restarted.identity == before.identity)
        _, miss = block.observe(requester, "peer-result-restarted-cache-miss", present=False)

        with requester.monitor() as destination_monitor:
            destination_marker = new_key()
            # As in the original comparison, only Rust publishes a dialable URL.
            hello = restarted if requester is advertised else advertised.hello(ipv4_endpoint=True)
            offer = initiator.harness.command_logs("reoffer-peer-hello", [*initiator.argv("hello"), hello.url])
            # When Rust restarts, C reuses the DHTU target for its unchanged
            # address. A fresh C GET makes it send to Rust and restores the
            # return route without republishing the original block.
            destination_attempts = monitored_miss(initiator, requester, destination_monitor, destination_marker)
            query_attempts, hit = block.observe(requester, "peer-result-exact-block", present=True)
            observe_after_gets(
                publisher, source_monitor, "peer-result-remote-get", lambda index: test_get_line(index, block.key),
                (source_marker, destination_marker), source_attempts + destination_attempts,
            )
            observe_after_gets(
                requester, destination_monitor, "peer-result-monitor-response",
                lambda index: block.monitor_line(f"RESPONSE #{index}"),
                (destination_marker, block.key), destination_attempts - 1 + query_attempts,
            )
    return {
        "key": block.key, "data": block.data, "put": put,
        "before_hello": before.stdout, "after_hello": restarted.stdout,
        "advertised_hello": hello.stdout, "offer": offer.stdout.name,
        "miss": miss, "hit": hit,
        "warm_monitor": warm_monitor["out_path"].name,
        "source_monitor": source_monitor["out_path"].name,
        "requester_monitor": destination_monitor["out_path"].name,
    }
