"""Production actor and fixture selection for each comparison."""
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from socket import socket
import sys
import time
from typing import Callable

import build_namecache_client
from build_api_probe import ApiProbe
from core_daemons import write_config as core_config
from daemon_compare import namecache_contract, namestore_contract, nat_contract, peerstore_contract
from daemon_compare.configuration import configuration_text, unix_service_options
from daemon_compare.datastore_contract import configuration as datastore_config
from daemon_compare.dns_fixture import NAMESERVER, RESOLV, require_private_dns
from daemon_compare.identity import create_peer_key, read_peer, write_peer_config, write_peer_key
from daemon_compare.inputs import verify_digests
from daemon_compare.processes import Harness, private_environment
from resolver_daemons import FIXTURES, HOSTS, host_queries, read_capture_fixture, retain_fixture
from resolver_daemons import write_config as resolver_config
from statistics_daemons import config as statistics_config

import cadet_ipc
import core_ipc
import datastore_ipc
import identity_ipc
from inputs import Inputs
from ipc_workload import MAX_CONCURRENCY, connect
import namecache_ipc
import namestore_ipc
import nat_ipc
import peerstore_ipc
import pils_ipc
from resolver_dns import ForwardDns
from resolver_ipc import ForwardHosts
import statistics_ipc
import statistics_watch


@dataclass(frozen=True)
class Dependency:
    reference_role: str
    endpoint: Path
    c_only: bool = False


@dataclass(frozen=True)
class Configuration:
    path: Path
    endpoint: Path
    database: Path | None = None
    dependencies: tuple[Dependency, ...] = ()

    def dependencies_for(self, implementation):
        """Return the required reference actors in dependency order."""
        return tuple(dep for dep in self.dependencies if implementation == "c" or not dep.c_only)


@dataclass(frozen=True)
class Deployment:
    configuration: Configuration
    environment: dict[str, str]


@dataclass(frozen=True)
class Preparation:
    harness: Harness
    inputs: Inputs
    runtime: Path
    report: dict
    timeout: float
    payload_bytes: int | None = None
    retained_records: int | None = None


@dataclass(frozen=True)
class Reopen:
    seed: Callable[[socket, float], None]
    ready: Callable[[socket, float], None]
    verify: Callable[[socket, float], None]


@dataclass(frozen=True)
class Workload:
    ready: Callable[[socket, float], None]
    exercise: Callable
    before_load: Callable[[str, Configuration, dict[str, str]], None] | None = None
    reopen: Reopen | None = None


@dataclass(frozen=True)
class DeferredWorkload:
    """Bind a workload to evidence from the original supporting services."""
    bind: Callable[[Deployment], Workload]


@dataclass(frozen=True)
class CommandCase:
    """A public command and the exact output expected from either implementation."""
    reference_role: str
    rust_target: tuple[str, str, str]
    arguments: tuple[str, ...]
    stdout: bytes


@dataclass(frozen=True)
class Payload:
    default: int
    minimum: int
    maximum: int
    unit: str


@dataclass(frozen=True)
class Profile:
    service: str
    configure: Callable[[Path], Configuration]
    prepare_workload: Callable[[Preparation], AbstractContextManager[Workload | DeferredWorkload]]
    command: CommandCase | None = None
    check_drained: Callable[[socket, float], None] | None = None
    storage_policy: dict[str, str] | None = None
    build_probe: ApiProbe | None = None
    # Scope and executable role in the same official C build receipt.
    reference_service: tuple[str, str] | None = None
    max_concurrency: int = MAX_CONCURRENCY
    load_rate_metric: str | None = None
    separate_primary_resources: bool = False
    payload: Payload | None = None


CLI_VALUE = 42
_SQLITE_STORAGE = {"c": "SQLite synchronous=OFF", "rust": "SQLite synchronous=EXTRA, fullfsync=ON"}
_SQLITE_WAL_AND_ROLLBACK = {
    "c": "SQLite WAL, synchronous=NORMAL",
    "rust": "SQLite rollback journal, synchronous=EXTRA, fullfsync=ON",
}
_NAMECACHE_STORAGE = {
    "c": _SQLITE_WAL_AND_ROLLBACK["c"] + "; lookups query SQLite",
    "rust": _SQLITE_WAL_AND_ROLLBACK["rust"] + "; lookups use a bounded in-memory index",
}
_IDENTITY_STORAGE = {
    "c": "per-ego files without fsync; DELETE syncs the replacement subsystem config",
    "rust": "atomic snapshot with file sync, directory sync where available, and readback",
}


def fixed_workload(ready, exercise):
    workload = Workload(ready, exercise)
    return lambda _preparation: nullcontext(workload)


@contextmanager
def resolver_workload(preparation, *, dns=False):
    output, report = preparation.harness.output, preparation.report
    if sys.platform != "linux":
        raise ValueError("the RESOLVER comparison requires a private Linux namespace")
    network = report["private_dns"] = {"before": require_private_dns()}
    sources = {"resolver.hosts": HOSTS, "resolver.resolv.conf": RESOLV}
    pinned = {name: read_capture_fixture(source, (FIXTURES / name).read_bytes())
              for name, source in sources.items()}
    fixture = report["resolver_fixture"] = {
        "files": {name: retain_fixture(output, name, source, pinned[name])
                  for name, source in sources.items()},
    }
    if dns:
        fixture.update(source="udp", upstream=f"{NAMESERVER}:53", query_types=["A", "AAAA"])
        with ForwardDns.serve() as forward:
            yield Workload(forward.ready, forward.exercise)
    else:
        queries = host_queries(pinned["resolver.hosts"])
        fixture.update(source="hosts", queries=[{"alias": alias, "address": str(address)}
                                                for alias, address in queries])
        hosts = ForwardHosts(queries)
        yield Workload(hosts.ready, hosts.exercise)
    network["after"] = require_private_dns()
    if network["before"] != network["after"]:
        raise ValueError("private DNS namespace changed during the RESOLVER comparison")
    for name, source in sources.items():
        read_capture_fixture(source, pinned[name])


def _namecache_fixture_inputs(preparation):
    harness, inputs = preparation.harness, preparation.inputs
    root = preparation.runtime / "fixture"
    root.mkdir(mode=0o700)
    fixture_conf = namecache(root).path
    harness.record_configuration(fixture_conf, copy_to=harness.output / "fixture.conf")
    return inputs.programs["driver"], fixture_conf, private_environment(root, empty_path=True) | inputs.reference.environment


def _namecache_block(path):
    with path.open("rb") as stream:
        return stream.read(namecache_ipc.MAX_VALUE_SIZE + 1)


@contextmanager
def namecache_workload(preparation):
    harness, inputs, timeout = preparation.harness, preparation.inputs, preparation.timeout
    driver, fixture_conf, fixture_env = _namecache_fixture_inputs(preparation)
    names = (namecache_contract.FIRST, namecache_contract.REPLACEMENT)
    paths = tuple(harness.output / name for name in names)
    observe = namecache_contract.observe_client
    observe(harness, "fixture", [driver, "-c", fixture_conf, "--", "fixture", *paths],
            "c", "fixture", fixture_env, timeout=timeout)

    first, replacement = (namecache_ipc.WarmLookup(_namecache_block(path)) for path in paths)
    harness.check("fixture-same-query", first.identity.key == replacement.identity.key)
    harness.check("fixture-distinct-blocks", first.identity.digest != replacement.identity.digest)
    blocks = {path: {"sha256": lookup.identity.digest.hex(), "bytes": len(lookup.expected)}
              for path, lookup in zip(paths, (first, replacement), strict=True)}
    preparation.report["namecache_fixture"] = {
        "blocks": {path.name: entry for path, entry in blocks.items()},
        "timed_block": paths[0].name,
        "startup_operation": "lookup-miss",
        "load_operation": "lookup-hit",
    }

    def seed(label, configuration, environment):
        observe(harness, label + "-seed",
                [driver, "-c", configuration.path, "--", "seed", paths[0]],
                "c", "seed", environment | inputs.reference.environment, timeout=timeout)
        deadline = time.monotonic() + timeout
        with connect(configuration.endpoint, deadline) as peer:
            first.verify_hit(peer, deadline)

    yield Workload(first.verify_miss, first.exercise, seed)
    verify_digests({path: entry["sha256"] for path, entry in blocks.items()})


@contextmanager
def namecache_cycle_workload(preparation):
    harness, report = preparation.harness, preparation.report
    count = report["settings"]["concurrency"]
    driver, fixture_conf, fixture_env = _namecache_fixture_inputs(preparation)
    directory = harness.output / "namecache-blocks"
    directory.mkdir(mode=0o700)
    namecache_contract.observe_client(harness, "cycle-fixture",
                                    [driver, "-c", fixture_conf, "--", "cycle-fixture", directory, str(count)],
                                    "c", "cycle-fixture", fixture_env, timeout=preparation.timeout)
    paths = tuple(directory / f"cycle-{index}.block" for index in range(count))
    cycle = namecache_ipc.MutationCycle(tuple(map(_namecache_block, paths)))
    blocks = dict(zip(paths, cycle.lookups, strict=True))
    report["namecache_fixture"] = {
        "blocks": {str(path.relative_to(harness.output)): {"sha256": lookup.identity.digest.hex(),
                                                          "bytes": len(lookup.expected)}
                   for path, lookup in blocks.items()},
        "startup_operation": "lookup-miss",
        "load_operation": "cache-hit-delete-miss",
        "maximum_live_keys": count,
    }
    yield Workload(cycle.ready, cycle.exercise)
    verify_digests({path: lookup.identity.digest.hex() for path, lookup in blocks.items()})


def statistics_ready(peer, deadline):
    statistics_ipc.roundtrip(peer, CLI_VALUE, deadline)


def statistics_watch_workload(preparation):
    preparation.report["settings"]["watchers_per_update"] = statistics_watch.WATCHERS_PER_UPDATE
    return nullcontext(Workload(statistics_watch.ready, statistics_watch.exercise))


def datastore_workload(preparation):
    if preparation.retained_records is not None:
        retained = datastore_ipc.RetainedRecords(preparation.retained_records, preparation.payload_bytes)
        return nullcontext(Workload(datastore_ipc.verify_empty, retained.exercise,
                                    reopen=Reopen(retained.seed, retained.ready, retained.verify)))
    records = datastore_ipc.Records(preparation.payload_bytes)
    return nullcontext(Workload(records.ready, records.exercise))


def peer_identity(preparation, deployment):
    inputs = preparation.inputs
    _, peer = read_peer(preparation.harness, inputs.programs["c_identity"],
                        ["-c", deployment.configuration.path, "-L", "ERROR"],
                        env=deployment.environment | inputs.reference.environment)
    return bytes.fromhex(peer.decode("ascii"))


def core_workload(preparation):
    preparation.report["deployment"] = {
        "primary": {"c": "official C CORE", "rust": "native Rust CORE"},
        "shared_dependencies": ["official C STATISTICS", "official C PILS"],
        "transport": "not started",
        "statistics": "C increments per-message-type counters on local delivery; Rust does not",
        "startup_scope": "Dependency startup plus CORE launch through first verified self-delivery; "
                         "PILS identity discovery excluded",
    }

    def bind(deployment):
        delivery = core_ipc.SelfDelivery(peer_identity(preparation, deployment), preparation.payload_bytes)
        return Workload(delivery.ready, delivery.exercise)

    return nullcontext(DeferredWorkload(bind))


def cadet_workload(preparation):
    preparation.report["deployment"] = {
        "primary": {"c": "official C CADET", "rust": "native Rust CADET"},
        "shared_dependencies": ["official C STATISTICS", "official C PILS", "official C PEERSTORE",
                                "official C CORE", "official C DHT"],
        "transport": "offline; DHT uses the local CORE underlay without peers or dial attempts",
        "startup_scope": "Dependency startup plus CADET launch through first verified local round trip and "
                         "channel retirement; PILS identity discovery excluded",
    }

    def bind(deployment):
        channels = cadet_ipc.LocalChannels(peer_identity(preparation, deployment), preparation.payload_bytes)
        return Workload(channels.ready, channels.exercise)

    return nullcontext(DeferredWorkload(bind))


def pils_workload(preparation):
    preparation.report["settings"]["signing_payload_bytes"] = pils_ipc.PAYLOAD_BYTES
    preparation.report["deployment"] = {
        "startup_scope": "Service launch through first verified signature",
    }
    return nullcontext(Workload(pils_ipc.ready, pils_ipc.exercise))


def nat_workload(fixture, preparation):
    preparation.report["settings"]["connection_lifecycle"] = "per-exchange"
    preparation.report["deployment"] = {
        "registration": {"transport": "udp", "binding": fixture.local, "candidate": fixture.candidate},
        "startup_scope": "Service launch through the first verified manual address notification",
        "load_scope": "New Unix connection, register, verify the manual address addition, then close",
    }
    registration = nat_ipc.Registration(fixture)
    return nullcontext(Workload(registration.ready, registration.exercise))


def peerstore_ready(peer, deadline):
    peerstore_ipc.verify_empty(peer, deadline)
    peerstore_ipc.roundtrip(peer, deadline)


def statistics(root):
    path, endpoint = root / "statistics.conf", root / "statistics.sock"
    statistics_config(path, endpoint, root / "statistics.dat")
    return Configuration(path, endpoint)


def statistics_watch_config(root):
    fixture = statistics(root)
    with fixture.path.open("a", encoding="utf-8") as config:
        config.write(f"\n[statistics-rust]\nMAX_CLIENTS = {statistics_watch.CLIENT_BUDGET}\n")
    return fixture


def datastore(root):
    path, database = root / "datastore.conf", root / "records.db"
    path.write_text(datastore_config(root, database), encoding="utf-8")
    return Configuration(path, root / "datastore.sock", database,
                         (Dependency("statistics", root / "statistics.sock", c_only=True),))


def core(root):
    path, key = root / "core.conf", root / "peer.key"
    create_peer_key(key)
    core_config(path, root, key)
    return Configuration(path, root / "core.sock", dependencies=(
        Dependency("statistics", root / "statistics.sock"),
        Dependency("pils", root / "pils.sock"),
    ))


def cadet(root):
    path, key = root / "cadet.conf", root / "peer.key"
    create_peer_key(key)
    support = ("statistics", "pils", "peerstore", "core", "dht")
    write_peer_config(path, root, key, (*support, "transport", "nse", "cadet"), {
        "cadet": {"ID_ANNOUNCE_TIME": "1 h"},
        "cadet-rust": {"PEER_MONOTIME_FILE": root / "cadet.monotime"},
        "statistics": {"DATABASE": root / "statistics.db"},
        "peerstore": {"DATABASE": "sqlite", "USE_INCLUDED_HELLOS": "NO"},
        "peerstore-sqlite": {"FILENAME": root / "peerstore.sqlite"},
        "dht": {"BUCKET_SIZE": 4, "CACHE_RESULTS": "YES", "DISABLE_TRY_CONNECT": "YES"},
        "dhtcache": {"DATABASE": "heap", "QUOTA": "4 MB", "DISABLE_BF_RC": "YES"},
        "dhtu-gnunet": {"ENABLED": "YES"},
        "dhtu-ip": {"ENABLED": "NO"},
    })
    return Configuration(path, root / "cadet.sock", dependencies=tuple(
        Dependency(role, root / f"{role}.sock") for role in support))


def pils(root):
    path, key = root / "pils.conf", root / "peer.key"
    write_peer_key(key, pils_ipc.FIXTURE_MASTER_KEY)
    write_peer_config(path, root, key, ("pils",))
    return Configuration(path, root / "pils.sock")


def nat(fixture, root):
    path = root / nat_contract.CONFIG
    path.write_text(fixture.configuration(root), encoding="utf-8")
    return Configuration(path, root / nat_contract.SOCKET)


def nat_profile(reference_fixture):
    fixture = nat_contract.FIXTURES[reference_fixture]
    return Profile("gnunet-service-nat", partial(nat, fixture), partial(nat_workload, fixture),
                   reference_service=(nat_contract.PROFILE, "service"))


def peerstore(root):
    path = root / peerstore_contract.CONFIG
    database = root / peerstore_contract.DATABASE
    path.write_text(peerstore_contract.configuration(root, database), encoding="utf-8")
    return Configuration(path, root / peerstore_contract.SOCKET, database=database)


def namestore(root):
    path = root / namestore_contract.CONFIG
    database = namestore_contract.database_file(root)
    database.parent.mkdir(mode=0o700)
    path.write_text(namestore_contract.configuration(root), encoding="utf-8")
    return Configuration(path, namestore_contract.socket_file(root, namestore_contract.PROFILE), database=database)


def namecache(root):
    path = root / namecache_contract.CONFIG
    database = namecache_contract.database_file(root)
    database.parent.mkdir(mode=0o700)
    path.write_text(namecache_contract.configuration(root), encoding="utf-8")
    return Configuration(path, root / namecache_contract.SOCKET, database=database)


def resolver(root):
    path, endpoint = root / "resolver.conf", root / "resolver.sock"
    resolver_config(path, endpoint)
    return Configuration(path, endpoint)


def identity(root):
    path, endpoint = root / "identity.conf", root / "identity.sock"
    settings = {
        "PATHS": {"GNUNET_HOME": root, "GNUNET_USER_RUNTIME_DIR": root},
        "identity": unix_service_options(endpoint) | {"EGODIR": root / "c-egos",
                                                       "SUBSYSTEM_CFG": root / "c-identity.conf"},
        "identity-rust": {"DIRECTORY": root / "rust-egos"},
        "statistics": {"DISABLE": "YES"},
    }
    path.write_text(configuration_text(settings), encoding="utf-8")
    return Configuration(path, endpoint)


PROFILES = {
    "statistics": Profile("gnunet-service-statistics", statistics,
                          fixed_workload(statistics_ready, statistics_ipc.exercise),
                          command=CommandCase(
                              "client", ("bin", "gnunet-statistics", "apps/gnunet-cli/Cargo.toml"),
                              ("-q", "-s", statistics_ipc.SUBSYSTEM, "-n", statistics_ipc.COUNTER),
                              f"{CLI_VALUE:16}\n".encode("ascii"))),
    "statistics-churn": Profile("gnunet-service-statistics", statistics,
                                fixed_workload(statistics_ready,
                                               partial(statistics_ipc.exercise, fresh_connections=True)),
                                reference_service=("statistics", "service")),
    "statistics-watch": Profile("gnunet-service-statistics", statistics_watch_config, statistics_watch_workload,
                                reference_service=("statistics", "service"),
                                max_concurrency=statistics_watch.MAX_WORKERS,
                                load_rate_metric="verified_notifications_per_second"),
    "datastore": Profile("gnunet-service-datastore", datastore,
                         datastore_workload,
                         check_drained=datastore_ipc.verify_empty, storage_policy=_SQLITE_STORAGE,
                         load_rate_metric="verified_record_bytes_per_second",
                         payload=Payload(datastore_ipc.DEFAULT_PAYLOAD_BYTES, datastore_ipc.MIN_PAYLOAD_BYTES,
                                         datastore_ipc.MAX_PAYLOAD_BYTES, "records")),
    "peerstore": Profile("gnunet-service-peerstore", peerstore,
                         fixed_workload(peerstore_ready, peerstore_ipc.exercise),
                         storage_policy=_SQLITE_STORAGE),
    "namestore": Profile("gnunet-service-namestore", namestore,
                         fixed_workload(namestore_ipc.ready, namestore_ipc.exercise),
                         storage_policy=_SQLITE_WAL_AND_ROLLBACK),
    "namecache": Profile("gnunet-service-namecache", namecache, namecache_workload,
                         storage_policy=_NAMECACHE_STORAGE,
                         build_probe=build_namecache_client.PROBE),
    "namecache-cycle": Profile("gnunet-service-namecache", namecache, namecache_cycle_workload,
                               reference_service=("namecache", "service"), storage_policy=_NAMECACHE_STORAGE,
                               build_probe=build_namecache_client.PROBE),
    "identity": Profile("gnunet-service-identity", identity,
                        fixed_workload(identity_ipc.ready, identity_ipc.exercise),
                        check_drained=identity_ipc.verify_empty, storage_policy=_IDENTITY_STORAGE,
                        reference_service=("namestore", "identity-service")),
    "core-local": Profile("gnunet-service-core", core, core_workload,
                          reference_service=("core", "service"),
                          load_rate_metric="verified_payload_bytes_per_second", separate_primary_resources=True,
                          payload=Payload(core_ipc.DEFAULT_PAYLOAD_BYTES, core_ipc.MIN_PAYLOAD_BYTES,
                                          core_ipc.MAX_PAYLOAD_BYTES, "payload")),
    "cadet-local": Profile("gnunet-service-cadet", cadet, cadet_workload,
                           reference_service=("cadet", "service"), max_concurrency=cadet_ipc.MAX_WORKERS,
                           load_rate_metric="verified_payload_bytes_per_second", separate_primary_resources=True,
                           payload=Payload(cadet_ipc.DEFAULT_PAYLOAD_BYTES, cadet_ipc.MIN_PAYLOAD_BYTES,
                                           cadet_ipc.MAX_PAYLOAD_BYTES, "payload")),
    "pils": Profile("gnunet-service-pils", pils, pils_workload,
                    command=CommandCase("identity", ("bin", "gnunet-pils", "apps/gnunet-pils/Cargo.toml"),
                                        ("-1",), pils_ipc.IDENTITY_LINE)),
    "nat-ipv4": nat_profile(nat_contract.PROFILE),
    "nat-ipv6": nat_profile(nat_contract.IPV6_PROFILE),
    "resolver": Profile("gnunet-service-resolver", resolver, resolver_workload),
    "resolver-dns": Profile("gnunet-service-resolver", resolver, partial(resolver_workload, dns=True),
                            reference_service=("resolver", "service")),
}
