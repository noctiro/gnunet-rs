"""Private configuration and process ownership for a DHT node comparison."""
import base64
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import tempfile
import time

from daemon_compare.dht_contract import ALPHABET, HELLO, RUNTIME_PREFIX, CacheMode, configuration
from daemon_compare.processes import Harness, private_environment

TO_GNUNET = bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", ALPHABET)


def new_key():
    return base64.b32encode(secrets.token_bytes(64)).rstrip(b"=").translate(TO_GNUNET).decode("ascii")


@dataclass(frozen=True)
class Programs:
    binaries: dict[str, Path]
    environment: dict[str, str]


@dataclass(frozen=True)
class Hello:
    url: str
    identity: bytes
    stdout: str


def read_hello(harness, argv, *, ipv4_endpoint=False, env=None, label="hello") -> Hello:
    """Read the ordinary DHT CLI's signed URL, optionally requiring its loopback address."""
    # The listener and the initial addressless PILS update can both precede
    # the signed HELLO for the actual bound socket.
    deadline = time.monotonic() + 10
    while (remaining := deadline - time.monotonic()) > 0:
        stdout = harness.command_logs(label, argv, timeout=remaining, env=env).stdout
        raw = stdout.read_bytes()
        if raw:
            match = HELLO.fullmatch(raw)
            harness.check("public-hello-url", match is not None)
            hello = Hello(raw[:-1].decode("ascii"), match[1], stdout.name)
            if not ipv4_endpoint:
                return hello
            if match[4]:
                address = re.fullmatch(rb"ip\+udp=127\.0\.0\.1(?:%3[Aa]|:)([0-9]{1,5})", match[4])
                harness.check("advertised-loopback-endpoint", address and 0 < int(address[1]) <= 65535)
                return hello
        time.sleep(.1)
    raise TimeoutError("DHT did not publish the required HELLO")


@dataclass(frozen=True)
class Node:
    harness: Harness
    clients: Programs
    config: Path

    def argv(self, role):
        return [self.clients.binaries[role], "-c", self.config, "-L", "ERROR"]

    def hello(self, *, ipv4_endpoint=False):
        return read_hello(self.harness, self.argv("hello"), ipv4_endpoint=ipv4_endpoint)

    @contextmanager
    def monitor(self):
        owned = self.harness.start("monitor", [*self.argv("monitor"), "-t", "8", "-T", "30 s"], watch=True)
        yield owned
        self.harness.finish(owned, require_stop=True)


@dataclass(frozen=True)
class Daemon:
    harness: Harness
    binary: Path
    config: Path
    socket: Path
    environment: dict[str, str]

    @contextmanager
    def running(self, label, *, capture=True):
        owned = self.harness.start(label, [self.binary, "-c", self.config, "-L", "ERROR"],
                                   env=self.environment)
        self.harness.ready_owned_unix(owned, self.socket, capture=capture)
        yield owned
        self.harness.finish(owned, require_stop=True)
        self.harness.check(label + "-socket-removed", not os.path.lexists(self.socket))


@dataclass(frozen=True)
class NodeSession:
    node: Node
    dht: Daemon
    cache_directory: Path


@contextmanager
def node_session(output, row, clients, services, *, port, cache=CacheMode.HEAP, images=None):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as tmp:
        runtime = Path(tmp).resolve(strict=True)
        if images is not None:
            row.update(owned_runtime=str(runtime), owned_uid=os.geteuid())
        config = output / "dht.conf"
        config.write_text(configuration(runtime, port, cache), encoding="utf-8")
        private = private_environment(runtime)
        cache_directory = runtime / "tmp"
        cache_directory.mkdir(mode=0o700)
        service_env = private | services.environment | {
            "TMPDIR": str(cache_directory), "SQLITE_TMPDIR": str(cache_directory),
        }
        with Harness(output, private | clients.environment, images, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)

            def daemon(role, name):
                return Daemon(harness, services.binaries[role], config, runtime / (name + ".sock"), service_env)

            with ExitStack() as dependencies:
                for name in ("statistics", "pils"):
                    if name in services.binaries:
                        dependencies.enter_context(daemon(name, name).running(name))
                yield NodeSession(Node(harness, clients, config), daemon("service", "dht"), cache_directory)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    if images is not None:
        row["owned_runtime_removed"] = not os.path.lexists(runtime)
        harness.check("owned-runtime-removed", row["owned_runtime_removed"])


@contextmanager
def running_node(output, row, clients, services, *, port):
    with node_session(output, row, clients, services, port=port) as session, session.dht.running("dht"):
        yield session.node
