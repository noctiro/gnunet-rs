"""Start and constrain the normal peer actors used for private comparisons."""

from dataclasses import dataclass
import os
from pathlib import Path
import socket
import time

from .identity import create_peer_key, write_peer_config
from .peer_topology import (
    C_START_ORDER, HELLO_LIMIT, HELLO_RETRY_SECONDS, LOOPBACK, QUIC_CREDENTIALS, START_SECONDS, Transport,
    checked_hello, configuration, endpoint,
)


def wait_until(deadline, description, observe, owners=(), *, interval=.025):
    while (remaining := deadline - time.monotonic()) > 0:
        for owner in owners:
            if owner["process"].poll() is not None:
                raise ValueError(f"{owner['row']['name']} exited before {description}")
        result = observe()
        if result is not None:
            return result
        time.sleep(min(interval, max(0, deadline - time.monotonic())))
    raise TimeoutError(f"{description} deadline elapsed")


def bounded_output(path, limit):
    with path.open("rb") as stream:
        output = stream.read(limit + 1)
    if len(output) > limit:
        raise ValueError(f"unexpected unbounded transcript: {path.name}")
    return output


def reserve_port(family, transport):
    domain = socket.AF_INET6 if family == 6 else socket.AF_INET
    with socket.socket(domain, transport.socket_type) as listener:
        listener.bind((LOOPBACK[family], 0))
        return listener.getsockname()[1]


@dataclass(frozen=True)
class Node:
    side: str
    transport: Transport
    family: int
    root: Path
    config: Path
    env: dict[str, str]
    hello_program: Path
    listener: dict
    services: tuple
    port: int

    @property
    def address(self):
        return LOOPBACK[self.family], self.port

    def stop_status(self, actor):
        if self.side == "c" and actor is self.listener:
            return self.transport.c_stop_status
        return 0

    def hello_argv(self, operation):
        return [self.hello_program, "-c", self.config, operation]


def node_config(harness, root, config, family, port, *, rust, transport=Transport.TCP, auxiliary_v4=None):
    if transport is Transport.QUIC and not all((root / file).is_file() for file in QUIC_CREDENTIALS.values()):
        raise ValueError("raw QUIC peers require prepared TLS credentials")
    state, ipc = root / "state", root / "ipc"
    state.mkdir(mode=0o700)
    ipc.mkdir(mode=0o700)
    create_peer_key(state / "peer.key")
    values, sockets = configuration(root, family, port, rust=rust, transport=transport, auxiliary_v4=auxiliary_v4)
    write_peer_config(config, root, state / "peer.key", sockets, values)
    row = harness.record_configuration(config)
    return state, ipc, sockets, row


def start_c(harness, root, output, family, reference, program, private, *, transport=Transport.TCP, label="c",
            readiness_interval=.02, start_actor=None, trace_transport=False, peerstore_ready=None):
    # C can advertise the configured port instead of the port assigned by bind.
    # Select a nonzero loopback port and verify its owner before sharing a HELLO.
    port = reserve_port(family, transport)
    auxiliary_v4 = reserve_port(4, transport) if transport is Transport.UDP and family == 6 else None
    config = output / f"{label}.conf"
    _, _, sockets, configuration = node_config(
        harness, root, config, family, port, rust=False, transport=transport, auxiliary_v4=auxiliary_v4)
    env = private | reference.environment
    services = {}
    launch = harness.start if start_actor is None else start_actor
    for name in C_START_ORDER:
        options = {"cwd": root} if transport is Transport.QUIC and name == "communicator" else {}
        actor_env = env
        if name == "transport" and trace_transport:
            # Trace admission and delivery metadata. CORE debug can log keys.
            actor_env = env | {"GNUNET_FORCE_LOG": "/".join(
                f";gnunet-service-transport[.]c$;^{function}$;;DEBUG" for function in (
                    "validation_transmit_on_queue", "handle_validation_challenge", "handle_validation_response",
                    "handle_client_send", "check_vl_transmission", "queue_send_msg", "finish_handling_raw_message",
                )
            )}
        actor = launch(f"{label}-{name}", [program[name], "-c", config, "-L", "ERROR"], env=actor_env, **options)
        path = sockets.get(name)
        services[name] = actor, path
        if name == "peerstore" and peerstore_ready is not None:
            peerstore_ready(actor, path)
        elif path is not None:
            harness.ready_owned_unix(actor, path, capture=False, interval=readiness_interval)
    listener, _ = services["communicator"]
    return Node("c", transport, family, root, config, env, program["hello"], listener,
                tuple(services.values()), port), configuration


def start_rust(harness, root, output, family, programs, env, *, transport=Transport.TCP, label="rust",
               readiness_interval=.02, start_actor=None):
    config = output / f"{label}.conf"
    state, ipc, sockets, configuration = node_config(harness, root, config, family, 0, rust=True, transport=transport)
    argv = [programs["rust_node"], "--state-directory", state, "--ipc-directory", ipc, "--config", config,
            "--no-dns", *transport.rust_bind_args(family)]
    launch = harness.start if start_actor is None else start_actor
    actor = launch(f"{label}-node", argv, env=env)
    actor["row"]["configuration"] = configuration
    harness.ready_owned_unix(actor, sockets["core"], capture=False, interval=readiness_interval)

    def ready():
        output = bounded_output(actor["out_path"], 256)
        if not output.endswith(b"\n"):
            return None
        match = transport.ready_pattern.fullmatch(output)
        if match is None:
            raise ValueError(f"expected exact Rust {transport.upper()} node readiness")
        address = match[2].decode("ascii")
        host, _, port = address.rpartition(":")
        if not port.isascii() or not port.isdecimal() or not 0 < int(port) <= 65535:
            raise ValueError(f"Rust node did not report a bound {transport.upper()} port")
        if endpoint(LOOPBACK[family], int(port)) != address:
            raise ValueError(f"Rust node reported an unexpected {transport.upper()} bind host: {host}")
        return match[1], output, int(port)

    peer, line, port = wait_until(time.monotonic() + START_SECONDS, "Rust node readiness",
                                  ready, (actor,), interval=readiness_interval)
    node = Node("rust", transport, family, root, config, env, programs["rust_hello"], actor, ((actor, None),), port)
    return node, configuration, peer, line, sockets


def read_hello(harness, node, expected, *, label=None):
    label = node.side if label is None else label
    address = endpoint(*node.address)
    deadline = time.monotonic() + START_SECONDS

    def export():
        logs = harness.command_logs(f"{label}-hello-export", node.hello_argv("--export-hello"),
                                    env=node.env, timeout=max(.01, deadline - time.monotonic()))
        identity = checked_hello(bounded_output(logs.stdout, HELLO_LIMIT), address, node.transport)
        if identity is None:
            return None
        harness.check(f"{label}-exact-hello", identity[1] == expected)
        return identity[0].decode("ascii"), logs.stdout

    return wait_until(deadline, f"{label} signed {node.transport.upper()} HELLO", export, (node.listener,), interval=HELLO_RETRY_SECONDS)


def open_gate(stack, path):
    os.mkfifo(path, 0o600)
    fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
    stack.callback(os.close, fd)
    return fd


def release_gate(fd, phase):
    if os.write(fd, phase) != len(phase):
        raise OSError("incomplete CORE probe gate write")
