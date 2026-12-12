"""Drive verified CORE traffic between one private sender and receiver."""
from contextlib import ExitStack
from dataclasses import dataclass
import re
import time

from daemon_compare.peer_nodes import bounded_output, open_gate, release_gate, wait_until
from daemon_compare.peer_tcp_contract import directed_circuit, owned_listener
from daemon_compare.peer_tcp_sockets import owned_inodes, read_tcp
from daemon_compare.peer_topology import Transport
from daemon_compare.processes import Harness
from daemon_compare.udp_sockets import observe as observe_udp
import loopback_counters
from native_probe import Transcript, result


ROLES = ("sender", "receiver")
ECHOED = re.compile(rb"ECHOED ([0-9]{1,6}) receiver_cpu_ns=([0-9]{1,20})\n")


@dataclass(frozen=True)
class ProbeBudget:
    setup: int
    warmup: int
    traffic: int

    @classmethod
    def for_timeout(cls, timeout):
        return cls(min(30, timeout), min(90, timeout), timeout)

    @property
    def watchdog(self):
        return self.setup + self.warmup + self.traffic


def receiver_cpu(line, expected):
    match = ECHOED.fullmatch(line)
    if match is not None:
        echoed, cpu_ns = map(int, match.groups())
        if echoed == expected and cpu_ns < 1 << 64:
            return cpu_ns
    raise ValueError("CORE receiver did not report the expected echo count and CPU time")


def udp_bindings(family, nodes):
    return observe_udp(family, {role: (node.listener["process"], node.address) for role, node in nodes})


def observe_ready(role, node):
    if node.transport is Transport.TCP:
        return owned_listener(read_tcp(node.family), owned_inodes(node.listener), node.address)
    if (bindings := udp_bindings(node.family, ((role, node),))) is not None:
        return bindings[role]
    return None


def exercise(harness: Harness, pair, peers, driver, official, options, sampler, row):
    """Set up one authenticated path; time only the probe's verified ACK window."""
    budget = ProbeBudget.for_timeout(options.timeout)
    deadline = time.monotonic() + budget.setup
    row["pending_phase"] = "startup"
    with ExitStack() as gates:
        release = []
        owners = []
        pace = options.pace
        pace_arguments = pace.arguments() if pace is not None else ()
        for index, (label, role) in enumerate(zip(ROLES, ("a", "b"), strict=True)):
            node = pair[index]
            local, remote = (peers[i][0] for i in (index, 1 - index))
            gate = node.root / "core-gate"
            release.append(open_gate(gates, gate))
            owner = harness.start(label + "-core-traffic", [driver, "-c", node.config, "-L", "ERROR",
                                  local, remote, role, gate, str(options.warmup), str(options.operations),
                                  str(options.window), str(budget.watchdog), str(options.payload_bytes),
                                  *pace_arguments],
                                  env=node.env | official, one_shot=True)
            owners.append(owner)
        sender, receiver = inputs = (Transcript(owners[0], companion=owners[1]),
                                     Transcript(owners[1], companion=owners[0]))
        for probe, peer in zip(inputs, peers, strict=True):
            probe.exact(f"READY {peer[0]}\n".encode("ascii"), deadline)

        src, dst = pair
        tcp = src.transport is Transport.TCP

        def snapshot_path():
            if tcp:
                return directed_circuit(read_tcp(src.family), owned_inodes(src.listener), owned_inodes(dst.listener),
                                        src.address[0], dst.address)
            return udp_bindings(src.family, zip(ROLES, pair, strict=True))

        path_key = "circuit" if tcp else "udp_bindings"
        row["pending_phase"] = "connection"
        path_label = "owned direct TCP circuit" if tcp else "owned loopback UDP bindings"
        release_gate(release[1], b"S")
        logs = harness.command_logs("sender-import-hello", src.hello_argv("--import-hello"),
                                    env=src.env, stdin=peers[1][1], timeout=max(0, deadline - time.monotonic()))
        if bounded_output(logs.stdout, 64) not in (b"HELLO imported.", b"HELLO imported.\n"):
            raise ValueError("sender did not report a normal HELLO import")

        if sampler is not None:
            # Keep PSS scans out of this short phase; idle snapshots provide them.
            sampler.begin("connection")
            connection_before = loopback_counters.snapshot(tcp=tcp)
            started = time.monotonic_ns()
        release_gate(release[0], b"S")
        for probe, other in ((sender, peers[1]), (receiver, peers[0])):
            probe.exact(f"CONNECTED {other[0]}\n".encode("ascii"), deadline)
        if sampler is not None:
            row["connect_to_core_ns"] = time.monotonic_ns() - started
            row["connection_network"] = loopback_counters.deltas(
                connection_before, loopback_counters.snapshot(tcp=tcp), tcp=tcp)
            row["connection_resources"] = sampler.end()

        row[path_key] = wait_until(deadline, path_label, snapshot_path, (src.listener, dst.listener))
        if not tcp and row[path_key] != row["udp_bindings_at_ready"]:
            raise ValueError("original UDP bindings changed during connection setup")
        row["pending_phase"] = "warmup"
        deadline = time.monotonic() + budget.warmup
        release_gate(release[0], b"W")
        sender.exact(f"WARMED {options.warmup}\n".encode("ascii"), deadline)

        row["pending_phase"] = "traffic"
        deadline = time.monotonic() + budget.traffic
        if sampler is not None:
            sampler.begin("traffic")
            traffic_before = loopback_counters.snapshot(tcp=tcp)
        release_gate(release[0], b"M")
        measured = sender.read(deadline, size=512 if pace is not None else 256)
        if sampler is not None:
            traffic_after = loopback_counters.snapshot(tcp=tcp)
            row["traffic_resources"] = sampler.end(endpoint_pss=True)
        traffic = result(measured, operations=options.operations, window=options.window,
                         payload_bytes=options.payload_bytes, pace=pace)
        row["pending_phase"] = "receiver-receipt"
        echo_cpu_ns = receiver_cpu(receiver.read(deadline, size=64), options.warmup + traffic["operations"])
        if sampler is not None:
            traffic["sender_cpu_ns"] = traffic.pop("driver_cpu_ns")
            traffic["receiver_cpu_ns"] = echo_cpu_ns
            row["traffic"] = traffic
            verified_bytes = traffic["operations"] * traffic["payload_bytes"]
            row["traffic_network"] = loopback_counters.deltas(
                traffic_before, traffic_after, tcp=tcp,
                verified_payload_bytes=verified_bytes or None,
            )
            if not verified_bytes:
                row["traffic_network"][loopback_counters.OVERHEAD] = None
        else:
            row["verified_traffic"] = {field: traffic[field] for field in ("operations", "payload_bytes")}
        if snapshot_path() != row[path_key]:
            raise ValueError(f"{path_label} changed during verified traffic")

        # Retire the receiver while the sender still owns its transport demand.
        row["pending_phase"] = "driver-exit"
        for index in (1, 0):
            release_gate(release[index], b"Q")
            inputs[index].finish(harness, deadline)
        del row["pending_phase"]
