#!/usr/bin/env python3
"""Compare GNS publication and resolution over local IPC and direct DHT peers."""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256 as sha256_bytes
from ipaddress import ip_address
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import re
import sys
import time

from build_reference import sha256
from daemon_compare import gns_delegation_contract as delegation_case, namestore_wire as ns
from daemon_compare.build_logs import MAX_CARGO_LOG, bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.configuration import configuration_bytes
from daemon_compare.dht_contract import TEST_MONITOR_ARGS, get_arguments
from daemon_compare.frame_relay import UnixFrameRelay
from daemon_compare.gns_local_contract import (
    CONFIGURATIONS, DIRECTIONS, IMAGE_PHASES, PROFILE, RECORD_LIFETIME, RECORD_LIFETIME_US, RECORDS,
    REFERENCE_PROFILE, RESOLUTION_SERVICES, RUNTIME_PREFIX, RUST_LOG_TARGETS, SERVICE_ORDER,
    STATISTICS_WATCH_BUILD, ZONE, daemon_roles, endpoint, local_configuration_sections,
    namecache_database,
)
from daemon_compare.gns_peer import PeerTrace, Round
from daemon_compare.gns_publication import PublicationTrace, Replacement
from daemon_compare.gns_query_output import MAX_LOOKUP_OUTPUT, lookup_answers
from daemon_compare.inputs import ROOT, ReferenceBuild, verify_digests
from daemon_compare.network import require_private_network
from daemon_compare.profiles import GNS_PEER_CASES
from daemon_compare.processes import Harness, artifact, private_environment
from reference.daemon_compare import gns_peer_contract as peer_contract
from daemon_compare.sqlite_witness import MAGIC, database_open_by, database_witness
from dht.node import Daemon, new_key, read_hello
from dht.operations import monitored_miss
from linux_image_contract import MAP_BYTES
from linux_images import Images


MONITOR_RECORD = ("monitor", "A", "192.0.2.62")
MONITOR_UPDATE = "192.0.2.63"
REPLACEMENT_LABEL = "replacement"
RECOVERY_LABEL = "cache-recovery"
DELEGATION_ZONE = delegation_case.PARENT
DELEGATION_LEAF = delegation_case.LEAF
PUBLIC_KEY = re.compile(rb"[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{58}\n")
EXEC_TRACER = Path(__file__).resolve().with_name("linux_exec_trace.py")
MAX_COMPILER_INFO = 16 * 1024
RUST_ROLES = tuple(role.removeprefix("rust_").replace("_", "-")
                   for role in RUST_LOG_TARGETS if role != "rust_helper")


@dataclass(frozen=True)
class Programs:
    binaries: dict[str, Path]
    loader: dict[str, str]
    official_c: bool


@dataclass(frozen=True)
class AddressRecord:
    value: str
    public: bool = False
    lifetime_us: int = RECORD_LIFETIME_US

    @property
    def kind(self):
        return "A" if ip_address(self.value).version == 4 else "AAAA"

    def recordline(self):
        return recordline(self.kind, self.value, public=self.public, lifetime_us=self.lifetime_us)

    def wire(self):
        address = ip_address(self.value)
        flags = ns.RELATIVE if self.public else ns.RELATIVE | ns.PRIVATE
        return ns.Record(self.lifetime_us, flags, 1 if address.version == 4 else 28, address.packed)


@dataclass(frozen=True)
class DelegatedZone:
    kind: str
    key: str
    address: str

    @property
    def label(self):
        return f"delegate-{self.kind.lower()}"


@dataclass(frozen=True)
class Delegation:
    parent_key: str
    children: tuple[DelegatedZone, ...]


WARM_REPLACEMENT = (REPLACEMENT_LABEL, "A", "192.0.2.71")
REPLACEMENT_PRIVATE = AddressRecord("192.0.2.72")
OLD_REPLACEMENT = (REPLACEMENT_PRIVATE, AddressRecord("2001:db8::71", public=True))
NEW_REPLACEMENT = (REPLACEMENT_PRIVATE, AddressRecord("2001:db8::72", public=True))
RECOVERY_RECORDS = (AddressRecord("192.0.2.73"), AddressRecord("2001:db8::73", public=True))
PEER_RECORDS = (
    AddressRecord(peer_contract.PRIVATE_ADDRESS),
    AddressRecord(peer_contract.PUBLIC_ADDRESS, public=True, lifetime_us=2 * RECORD_LIFETIME_US),
)


def write_settings(path, sections):
    with path.open("xb") as stream:
        stream.write(configuration_bytes(sections))
    return path


@dataclass(frozen=True)
class Configs:
    service: Path
    client: Path
    arm: Path
    client_arm: Path
    publisher: Path
    resolver: Path
    namecache_database: Path
    public_resolver: Path | None
    public_lookup: Path | None


@dataclass(frozen=True)
class PeerConfig:
    port: int
    dht_relay: Path


def write_configs(output, runtime, *, c_service, rust_helper, trace=None, peer=None):
    if trace is not None and peer is not None:
        raise ValueError("local and peer GNS relays use distinct configurations")
    database = namecache_database(runtime)
    data = database.parent
    data.mkdir(mode=0o700)
    sections = local_configuration_sections(runtime, c_service=c_service, rust_helper=rust_helper)
    service = sections["service"]
    if peer is not None:
        service["dhtu-ip"]["UDP_PORT"] = peer.port
    normal = {name: write_settings(output / filename, sections[name])
              for name, filename in CONFIGURATIONS.items()}
    publisher = resolver = normal["service"]
    public_resolver = public_lookup = None
    if trace is not None:
        publisher = write_settings(output / "publisher.conf", service | {
            "namestore": service["namestore"] | {"UNIXPATH": trace.path("namestore")},
            "namecache": service["namecache"] | {"UNIXPATH": trace.path("publisher-cache")},
            "dht": service["dht"] | {"UNIXPATH": trace.path("dht")},
            "zonemaster-rust": service["zonemaster-rust"] | {"CONTROL_TIMEOUT": "25 s"},
        })
        resolver = write_settings(output / "resolver.conf", service | {
            "namecache": service["namecache"] | {"UNIXPATH": trace.path("gns-cache")},
        })
        public_gns = endpoint(runtime, "gns-public") | {"INTERCEPT_DNS": "NO"}
        public_resolver = write_settings(output / "public-resolver.conf", service | {
            "gns": public_gns,
            # The primary resolver still owns the default checkpoint.
            "gns-rust": {"EXPIRY_DIRECTORY": data / "gns-public-expiry"},
            "namecache": service["namecache"] | {"DISABLE": "YES"},
            "dht": service["dht"] | {"UNIXPATH": trace.path("gns-dht")},
        })
        public_lookup = write_settings(output / "public-lookup.conf",
                                       sections["client"] | {"gns": public_gns})
    elif peer is not None:
        via_relay = service | {"dht": service["dht"] | {"UNIXPATH": peer.dht_relay}}
        publisher = write_settings(output / peer_contract.DHT_CLIENT_CONFIG, via_relay)
        public_resolver = write_settings(output / peer_contract.PUBLIC_RESOLVER_CONFIG, via_relay | {
            "namecache": service["namecache"] | {"DISABLE": "YES"},
        })
        public_lookup = normal["service"]

    return Configs(
        **normal, publisher=publisher, resolver=resolver, namecache_database=database,
        public_resolver=public_resolver, public_lookup=public_lookup,
    )


def read_bounded(path, limit):
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError(f"GNS comparison input exceeded the expected bound: {path}")
    return value


def read_zone_key(harness, check, logs, *, kind=None):
    key = read_bounded(logs.stdout, 59)
    if kind is not None:
        value = delegation_case.typed_zone_key(key, kind)
        harness.check(check, True)
        return value
    harness.check(check, PUBLIC_KEY.fullmatch(key) is not None)
    return key[:-1].decode("ascii")


def recordline(kind, value, *, public=False, lifetime_us=RECORD_LIFETIME_US):
    flags = "pr" if public else "r"
    return f"  {kind} {lifetime_us} [{flags}] {value}\n".encode("ascii")


def exact_private_records(stdout, records=RECORDS, *, zone=ZONE):
    expected = [(f"{label}.{zone}:\n".encode(), recordline(kind, value))
                for label, kind, value in records]
    lines = stdout.splitlines(keepends=True)
    return len(lines) == 2 * len(expected) and sorted(zip(lines[::2], lines[1::2])) == sorted(expected)


def lookup(harness, name, programs, config, env, authority, label, record_type, *,
           duration="3 s", timeout=5, expected=0):
    binary = programs.binaries["client"]
    logs = harness.command_logs(name, [binary, "-c", config, "-L", "ERROR", "--raw",
                                       "-T", duration, "-u", f"{label}.{authority}", "-t", record_type],
                                expected=expected, timeout=timeout, env=env)
    return lookup_answers(read_bounded(logs.stdout, MAX_LOOKUP_OUTPUT), official_c=programs.official_c,
                          exit_code=expected)


def wait_for_cache(query, records, *, timeout=15, max_attempts=None):
    """Read an exact record set for each local label using the same-side ego."""
    groups = {}
    for label, kind, value in records:
        groups.setdefault(label, []).append((kind, value))
    deadline = time.monotonic() + timeout
    for label, group in groups.items():
        # Lookup types guide resolution but do not filter the returned set.
        kind = group[0][0] if len(group) == 1 else "ANY"
        expected = sorted((value + "\n").encode("ascii") for _, value in group)
        attempt = 0
        while time.monotonic() < deadline and (max_attempts is None or attempt < max_attempts):
            attempt += 1
            observed = query(f"cache-{label}-{attempt}", label, kind)
            if sorted(observed.splitlines(keepends=True)) == expected:
                break
            if observed:
                raise ValueError(f"unexpected private GNS value for {label} ({kind})")
            time.sleep(min(.15, max(0, deadline - time.monotonic())))
        else:
            raise TimeoutError(f"private GNS publication not visible for {label} ({kind})")


def store_private(command, name, zone, label, kind, value):
    command(name, "namestore-cli", "-z", zone, "-a", "-n", label,
            "-t", kind, "-V", value, "-e", RECORD_LIFETIME)


def stage_delegation(harness, command, child):
    label, kind, address = child.label, child.kind, child.address
    command(label + "-create", "identity-cli", "-C", label, *child.creation_flags)
    logs = command(label + "-read-key", "identity-cli", "-d", "-e", label, "-q")
    key = read_zone_key(harness, label + "-child-public-key", logs, kind=kind)
    store_private(command, label + "-store-key", DELEGATION_ZONE, label, kind, key)
    store_private(command, label + "-store-leaf", label, DELEGATION_LEAF, "A", address)
    return DelegatedZone(kind, key, address)


def stage_delegations(harness, command):
    command("delegation-create-parent", "identity-cli", "-C", DELEGATION_ZONE)
    logs = command("delegation-read-parent", "identity-cli", "-d", "-e", DELEGATION_ZONE, "-q")
    return Delegation(read_zone_key(harness, "delegation-parent-key", logs, kind="EDKEY"),
                      tuple(stage_delegation(harness, command, child) for child in delegation_case.CHILDREN))


def require_delegation_records(harness, command, delegation):
    keys = {delegation.parent_key, *(child.key for child in delegation.children)}
    harness.check("delegation-distinct-zones", len(keys) == len(delegation.children) + 1)

    def listed(name, zone, records):
        logs = command(name, "namestore-cli", "-z", zone, "-D", "-r")
        return delegation_case.exact_private_listing(read_bounded(logs.stdout, 1024), zone, records)

    harness.check("delegation-private-parent", listed("delegation-list-parent", DELEGATION_ZONE,
                  tuple((child.label, child.kind, child.key) for child in delegation.children)))
    for child in delegation.children:
        harness.check(child.label + "-private-leaf", listed(child.label + "-list", child.label,
                      ((DELEGATION_LEAF, "A", child.address),)))


def warm_delegations(delegation, local, *, max_attempts=None):
    for child in delegation.children:
        label = child.label
        # Read each record directly from its local zone before exercising recursion.
        wait_for_cache(lambda name, entry, kind: local(name, DELEGATION_ZONE, entry, kind),
                       ((label, child.kind, child.key),), max_attempts=max_attempts)
        wait_for_cache(lambda name, entry, kind: local(f"{label}-{name}", label, entry, kind),
                       ((DELEGATION_LEAF, "A", child.address),), max_attempts=max_attempts)


def check_delegated_answers(harness, delegation, opposing):
    for child in delegation.children:
        label = child.label
        key = opposing(label + "-key", delegation.parent_key, label, child.kind)
        harness.check(label + "-key-exact", key == (child.key + "\n").encode("ascii"))
        answer = opposing(label + "-answer", delegation.parent_key, f"{DELEGATION_LEAF}.{label}", "A")
        harness.check(label + "-answer-exact", answer == (child.address + "\n").encode("ascii"))


def check_delegations(harness, delegation, local, opposing):
    warm_delegations(delegation, local)
    check_delegated_answers(harness, delegation, opposing)


def settle_publication(harness, trace, phase, probe, records, commit):
    name = phase.name
    trace.wait("a delayed private relative row", lambda: phase.stale is not None)
    label = phase.stale.scope.label.decode("ascii")
    _, kind, value = next(record for record in records if record[0] == label)
    harness.check(name + "-original-answer", probe(name + "-before", label, kind) == (value + "\n").encode("ascii"))
    trace.wait("the target query in NAMECACHE", lambda: phase.query is not None)

    commit(name, label)
    old_puts = trace.dht_puts()
    phase.stale_gate.set()
    trace.wait("ordinary authority lookup and resumed stream credit", lambda: phase.resumed)
    harness.check(name + "-stale-row-discarded", trace.cache_writes(phase) == 0 and trace.dht_puts() == old_puts,
                  {"label": label, "lookup": phase.authority})

    trace.wait("a real monitor successor for the held label", lambda: phase.successor)
    phase.successor_gate.set()
    trace.wait("the acknowledged NAMECACHE projection", lambda: phase.acknowledged)
    return label, kind


def withdraw(harness, trace, phase, service_command, probe, records):
    def commit(name, label):
        service_command(name + "-delete", "namestore-cli", "-z", ZONE, "-d", "-n", label)
        listed = service_command(name + "-list", "namestore-cli", "-z", ZONE, "-D", "-r")
        remaining = tuple(record for record in records if record[0] != label)
        harness.check(name + "-authoritative-delete", exact_private_records(read_bounded(listed.stdout, 1024), remaining))

    label, kind = settle_publication(harness, trace, phase, probe, records, commit)
    harness.check(phase.name + "-local-miss", probe(phase.name + "-after", label, kind) == b"")
    return tuple(record for record in records if record[0] != label)


def import_group(harness, service_command, name, label, records):
    data = f"{label}.{ZONE}:\n".encode("ascii") + b"".join(record.recordline() for record in records)
    fixture = harness.retain_bytes(name + ".records", data)
    service_command(name, "namestore-cli", "--from-stdin", "--batch-size", "1",
                    stdin=harness.output / fixture["path"])


def replace(harness, trace, service_command, publish, probe):
    label = REPLACEMENT_LABEL
    # Only the public record differs between the held and committed rows.
    # The warm cache predates both, so the private transition is observable.
    original = WARM_REPLACEMENT
    publish("replace-monitor-publish-original", *original)
    wait_for_cache(probe, (original,))
    replacement = Replacement(original=frozenset(record.wire() for record in OLD_REPLACEMENT),
                              committed=frozenset(record.wire() for record in NEW_REPLACEMENT))
    phase = trace.delay("monitor", (label,), replacement=replacement)
    header = f"{label}.{ZONE}:\n".encode("ascii")

    import_group(harness, service_command, phase.name + "-write-stale", label, OLD_REPLACEMENT)

    def commit(name, label):
        import_group(harness, service_command, name + "-commit", label, NEW_REPLACEMENT)
        listed = service_command(name + "-list", "namestore-cli", "-z", ZONE, "-D", "-r", "-n", label)
        observed = read_bounded(listed.stdout, 1024).splitlines(keepends=True)
        harness.check(name + "-authoritative-replacement",
                      observed[:1] == [header] and sorted(observed[1:]) ==
                      sorted(record.recordline() for record in NEW_REPLACEMENT))

    settle_publication(harness, trace, phase, probe, (original,), commit)
    expected = sorted((record.value + "\n").encode("ascii") for record in NEW_REPLACEMENT)
    observed = probe(phase.name + "-local", label, "ANY").splitlines(keepends=True)
    harness.check(phase.name + "-local-exact", sorted(observed) == expected)
    trace.wait("the replacement's distinct public DHT submission", lambda: phase.public_block is not None)
    harness.check(phase.name + "-cache-readback", phase.cache_readback)
    return phase


def recover_namecache(harness, trace, service_command, probe):
    name, label, records = "recover-namecache", RECOVERY_LABEL, RECOVERY_RECORDS
    phase = trace.recover_readback(label, (record.wire() for record in records))
    harness.check(name + "-local-miss", probe(name + "-before", label, "ANY") == b"")
    trace.wait("the recovery label's local query key", lambda: phase.query is not None)
    import_group(harness, service_command, name + "-import", label, records)
    trace.wait("the original acknowledged cache readback to disconnect", lambda: phase.disconnected)
    harness.check(name + "-readback-disconnected", phase.disconnected,
                  {"cache_connection": phase.abandoned.connection, "expiration_us": phase.abandoned.block.expiration})
    trace.wait("new NAMESTORE inventory replay and completion", lambda: phase.inventoried and phase.inventory_ended)
    harness.check(name + "-inventory-replayed", phase.inventoried and phase.inventory_ended,
                  {"monitor_connection": phase.monitor, "inventory_connection": phase.inventory[0]})
    trace.wait("a DHT PUT after fresh NAMECACHE readback", lambda: phase.public_block is not None)
    harness.check(name + "-fresh-cache-before-put", phase.refreshed.readback,
                  {"cache_connection": phase.refreshed.connection, "local_expiration_us": phase.refreshed.block.expiration,
                   "public_expiration_us": phase.public_block.expiration})
    expected = sorted((record.value + "\n").encode("ascii") for record in records)
    observed = probe(name + "-local", label, "ANY").splitlines(keepends=True)
    harness.check(name + "-local-exact", sorted(observed) == expected)
    return phase


def check_public_projection(harness, trace, name, phase, records, read_public):
    expected = b"".join((record.value + "\n").encode("ascii") for record in records if record.public)
    harness.check(name + "-public-only", read_public() == expected)
    trace.wait("the exact published block from DHT", lambda: phase.public_result)
    harness.check(name + "-dht-readback", phase.public_result)


def require_images(images, row, expected, participants, phases, *, trace_commands=False):
    daemons = [command for command in row["commands"] if not command["one_shot"]]
    if [command["name"] for command in daemons] != list(expected):
        raise ValueError("unexpected GNS daemon set")
    retained = {}

    def retain(name, snapshot, digest):
        binary = snapshot.get("binary")
        if not binary or binary["sha256"] != digest:
            raise ValueError("missing or changed GNS process images: " + name)
        mapped = [item["artifact"] for item in snapshot["mapped_files"]]
        if (not mapped or mapped[0] != binary
                or {ref["path"]: ref["sha256"] for ref in mapped[1:]} != snapshot["loaded_files"]):
            raise ValueError("inconsistent GNS mapped-file inventory: " + name)
        for ref in mapped:
            if retained.setdefault(images.output / ref["path"], ref["sha256"]) != ref["sha256"]:
                raise ValueError("conflicting retained GNS image: " + ref["path"])

    for command in daemons:
        name = command["name"]
        actor = participants[expected[name]]
        ready, closing = (command.get(phase, {}) for phase in phases)
        if (ready != closing or ready.get("argv") != command["argv"] or command["argv"][0] != actor["path"]
                or ready.get("binary", {}).get("sha256") != actor["sha256"]):
            raise ValueError("missing or changed GNS daemon images: " + name)
        retain(name, ready, actor["sha256"])
    one_shots = [command for command in row["commands"] if command["one_shot"]]
    if trace_commands:
        digests = {actor["path"]: actor["sha256"] for actor in participants.values()}
        for command in one_shots:
            trace = command["exec_trace"]
            digest = digests[trace["program"]]
            for snapshot in trace["images"].values():
                retain(command["name"], snapshot, digest)
    verify_digests(retained)
    row["linux_image_capture"] = {
        "status": "matched", "matched": expected,
        "unobserved_one_shot": [] if trace_commands else [command["name"] for command in one_shots],
    }


def compare_direction(output, row, client, service, *, direction, rust_helper, local_profile=None,
                      images=None, participants=None):
    c_service = DIRECTIONS[direction][1] == "c"
    delegation_only = local_profile == delegation_case.PROFILE
    output.mkdir(mode=0o700)
    with TemporaryDirectory(prefix=RUNTIME_PREFIX, dir="/tmp") as temporary:
        runtime = Path(temporary)
        private = private_environment(runtime, empty_path=True)
        service_env, client_env = private | service.loader, private | client.loader
        trace = None if c_service or local_profile else PublicationTrace(runtime)
        if local_profile:
            row.update(runtime_root=str(runtime), owned_uid=os.geteuid())
        configs = write_configs(output, runtime, c_service=c_service, rust_helper=rust_helper, trace=trace)
        with ExitStack() as relays, Harness(output, private, images, report=row) as harness:
            row["configurations"] = {name: harness.record_configuration(getattr(configs, name))
                                     for name in CONFIGURATIONS}
            if trace is not None:
                for name in ("publisher", "resolver", "public_resolver", "public_lookup"):
                    row["configurations"][name] = harness.record_configuration(getattr(configs, name))
                for relay in trace.relays():
                    relays.enter_context(relay)
            running = []

            def start(name, programs, role, config, env, *, socket_name=None):
                argv = [programs.binaries[role], "-c", config, "-L", "ERROR"]
                owned = harness.start(name, argv, env=env)
                sock = runtime / ((socket_name or name) + ".sock")
                harness.ready_owned_unix(owned, sock, capture=False)
                entry = (name, owned, sock)
                running.append(entry)
                return entry

            def stop(entry):
                name, owned, sock = entry
                if images is not None:
                    harness.capture_images(owned, IMAGE_PHASES[1])
                harness.finish(owned, require_stop=True)
                harness.check(name + "-socket-removed", not os.path.lexists(sock))

            start("arm", service, "arm", configs.arm, service_env)
            start("client-arm", client, "arm", configs.client_arm, client_env)
            normal_services = {name: start(name, service, role, configs.service, service_env)
                               for role, name in SERVICE_ORDER}

            def service_command(name, role, *args, stdin=None):
                return harness.command_logs(name, [service.binaries[role], "-c", configs.service,
                                                   "-L", "ERROR", *args], env=service_env, stdin=stdin)

            def publish(name, label, kind, value):
                store_private(service_command, name, ZONE, label, kind, value)

            zone_key = None
            if not delegation_only:
                service_command("create-zone", "identity-cli", "-C", ZONE)
                zone_key = read_zone_key(harness, "public-zone-key",
                                        service_command("get-zone", "identity-cli", "-d", "-e", ZONE, "-q"))
                for label, kind, value in RECORDS:
                    publish(f"publish-{kind.lower()}", label, kind, value)
                listed = service_command("list-private", "namestore-cli", "-z", ZONE, "-D", "-r")
                harness.check("namestore-private-records", exact_private_records(read_bounded(listed.stdout, 1024)))
            delegation = None if local_profile == PROFILE else stage_delegations(harness, service_command)
            if delegation_only:
                require_delegation_records(harness, service_command, delegation)
            # Existing rows participate in ZONEMASTER's initial inventory.
            # A listening socket alone cannot prove its monitor is registered.
            publisher = start("zonemaster", service, "zonemaster", configs.publisher, service_env)
            gns = start("gns", service, "service", configs.resolver, service_env)[1]["process"]

            def local(name, authority, label, kind):
                return lookup(harness, name, service, configs.service, service_env, authority, label, kind)

            def probe(name, label, kind):
                return local(name, ZONE, label, kind)

            def opposing(name, authority, label, kind):
                answers = lookup(harness, name, client, configs.client, client_env, authority, label, kind)
                if local_profile:
                    harness.check(name + "-original-gns-alive", gns.poll() is None, {"pid": gns.pid})
                return answers

            if not delegation_only:
                wait_for_cache(probe, RECORDS)
                harness.check("local-cache-projection", True, {"labels": [record[0] for record in RECORDS]})
            elif delegation is not None:
                warm_delegations(delegation, local, max_attempts=delegation_case.MAX_CACHE_ATTEMPTS)
                harness.check("local-delegation-projection", True, {"labels": [child.label for child in delegation.children]})
            database = configs.namecache_database
            harness.check("namecache-storage-created", database.is_file() and not database.is_symlink())
            with database_witness(database) as witness:
                harness.check("namecache-sqlite-storage", witness["header"] == MAGIC.hex(), witness)
                if local_profile:
                    namecache = normal_services["namecache"][1]["process"]
                    harness.check("namecache-opens-sqlite", database_open_by(namecache, witness),
                                  {**witness, "owned_pid": namecache.pid})
                    if images is not None:
                        for _, daemon, _ in running:
                            harness.capture_images(daemon, IMAGE_PHASES[0])
                if zone_key is not None:
                    for label, kind, value in RECORDS:
                        name = "lookup-" + kind.lower()
                        harness.check(name + "-exact-answer",
                                      opposing(name, zone_key, label, kind) == (value + "\n").encode("ascii"))
                elif delegation is not None:
                    check_delegated_answers(harness, delegation, opposing)
            if delegation is not None and not delegation_only:
                check_delegations(harness, delegation, local, opposing)
            harness.check("reconciliation-inactive",
                          all(not os.path.lexists(runtime / (name + ".sock")) for name in ("core", "setu")))
            if trace is not None:
                stop(publisher)
                running.remove(publisher)
                inventory = trace.delay("inventory", (label for label, _, _ in RECORDS))
                start("zonemaster-restarted", service, "zonemaster", configs.publisher, service_env,
                      socket_name="zonemaster")
                remaining = withdraw(harness, trace, inventory, service_command, probe, RECORDS)
                trace.wait_for_monitor()
                # Keep the fresh monitor label out of the restarted inventory
                # so a legitimate refresh cannot look like a stale cache write.
                trace.wait_for_inventory_end()
                publish("publish-monitor-label", *MONITOR_RECORD)
                wait_for_cache(probe, (MONITOR_RECORD,))
                label, kind, _ = MONITOR_RECORD
                monitor = trace.delay("monitor", (label,))
                publish("update-monitor-label", label, kind, MONITOR_UPDATE)
                withdraw(harness, trace, monitor, service_command, probe, (*remaining, MONITOR_RECORD))
                harness.check("withdraw-no-public-put", trace.dht_puts() == 0)
                replacement = replace(harness, trace, service_command, publish, probe)
                start("gns-public", service, "service", configs.public_resolver, service_env)

                def read_public(name, label):
                    return lookup(harness, name + "-public", client, configs.public_lookup, client_env,
                                  zone_key, label, "ANY")

                check_public_projection(harness, trace, replacement.name, replacement, NEW_REPLACEMENT,
                                        lambda: read_public(replacement.name, REPLACEMENT_LABEL))
                for phase in (inventory, monitor, replacement):
                    harness.check(phase.name + "-single-cache-write", trace.cache_writes(phase) == 1)
                harness.check(replacement.name + "-single-public-put", trace.dht_puts() == 1)
                recovery = recover_namecache(harness, trace, service_command, probe)
                check_public_projection(harness, trace, "recover-namecache", recovery, RECOVERY_RECORDS,
                                        lambda: read_public("recover-namecache", RECOVERY_LABEL))

            for entry in reversed(running):
                stop(entry)
            relays.close()
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    if local_profile:
        row["owned_runtime_removed"] = not os.path.lexists(runtime)
        harness.check("owned-runtime-removed", row["owned_runtime_removed"])
        if images is not None:
            require_images(images, row, daemon_roles(direction), participants, IMAGE_PHASES)


class PeerHarness(Harness):
    """Trace short-lived CLI actors without forking in the relay owner."""

    def command_logs(self, name, argv, expected=0, timeout=15, *, env=None, while_running=None, stdin=None):
        if self.images is None:
            return super().command_logs(name, argv, expected, timeout, env=env,
                                        while_running=while_running, stdin=stdin)
        if while_running is not None:
            raise ValueError("a traced GNS CLI has no live caller callback")
        expected_argv = list(map(str, argv))
        with TemporaryDirectory(prefix=".exec-", dir=self.output) as temporary:
            receipt = Path(temporary) / "process.json"
            wrapper = [sys.executable, "-B", "-E", EXEC_TRACER, "--output", self.images.output,
                       "--single-receipt", receipt, "--", *argv]
            logs = super().command_logs(name, wrapper, expected, timeout, env=env, stdin=stdin)
            # Reconcile only after confirming the other writer has retired.
            self.images.refresh_extent()
            trace = json.loads(read_bounded(receipt, 2 * MAP_BYTES))
        row = self.commands[-1]
        if (type(trace["pid"]) is not int or trace["pid"] <= 0 or trace["pid"] == row["pid"]
                or trace["program"] != expected_argv[0] or trace["exit_code"] != row["exit_code"]
                or set(trace["images"]) != {"executed", "exiting"}
                or trace["images"]["executed"].get("argv") != expected_argv):
            raise ValueError("GNS CLI trace does not match its invocation: " + name)
        row.update(supervisor_pid=row["pid"], pid=trace["pid"], argv=expected_argv, exec_trace=trace)
        return logs


@dataclass(frozen=True)
class GnsPeer:
    name: str
    programs: Programs
    environment: dict[str, str]
    configs: Configs
    runtime: Path
    relay_path: Path
    harness: Harness

    def argv(self, role, config=None):
        return [self.programs.binaries[role], "-c", config or self.configs.service, "-L", "ERROR"]

    def command(self, label, role, *args, stdin=None, timeout=15):
        return self.harness.command_logs(label, [*self.argv(role), *args], env=self.environment, stdin=stdin,
                                         timeout=timeout)

    def daemon(self, role, socket_name, *, config=None):
        return Daemon(self.harness, self.programs.binaries[role], config or self.configs.service,
                      self.runtime / (socket_name + ".sock"), self.environment)

    def monitor(self, label):
        argv = self.argv("dht-monitor", self.configs.publisher)
        return self.harness.start(label, [*argv, *peer_contract.DHT_MONITOR_ARGS], env=self.environment)

    def relay(self, observe, *, connected=None):
        return UnixFrameRelay(self.relay_path, self.runtime / "dht.sock", observe, connected=connected)

    def query(self, name, authority, kind="ANY", *, config=None, **bounds):
        return lookup(self.harness, name, self.programs, config or self.configs.service,
                      self.environment, authority, peer_contract.LABEL, kind, **bounds)


def peer_node(harness, base, name, programs, port, rust_helper):
    output, runtime = harness.output / name, base / name
    output.mkdir(mode=0o700)
    runtime.mkdir(mode=0o700)
    relay_path = runtime / peer_contract.RELAY_SOCKET
    env = private_environment(runtime, empty_path=True) | programs.loader
    configs = write_configs(output, runtime, c_service=name == "c", rust_helper=rust_helper,
                            peer=PeerConfig(port, relay_path))
    for config in (configs.service, configs.arm, configs.publisher, configs.public_resolver):
        harness.record_configuration(config)
    return GnsPeer(name, programs, env, configs, runtime, relay_path, harness)


def compare_peer_publication(output, row, source, rust, official, rust_helper, *, images=None, participants=None):
    output.mkdir(mode=0o700)
    with (TemporaryDirectory(prefix="gn-gnsp-", dir="/tmp") as temporary,
          PeerHarness(output, {}, images, report=row) as harness):
        base = Path(temporary)
        c = peer_node(harness, base, "c", official, 6666, rust_helper)
        rs = peer_node(harness, base, "rust", rust, 6667, rust_helper)
        publisher, reader = (c, rs) if source == "c" else (rs, c)
        row.update(publisher=publisher.name, requester=reader.name, runtime_root=str(base), owned_uid=os.geteuid())
        trace = PeerTrace(with_credentials=True)
        with ExitStack() as daemons:
            daemons.enter_context(publisher.relay(trace.source, connected=trace.connection_observer("source")))
            for node in c, rs:
                daemons.enter_context(node.daemon("arm", "arm", config=node.configs.arm).running(node.name + "-arm"))
                for role in peer_contract.NODE_DEPENDENCIES:
                    daemons.enter_context(node.daemon(role, role).running(f"{node.name}-{role}"))
            for role, name in (("identity-service", "identity"), ("namestore", "namestore"), ("dht", "dht")):
                daemons.enter_context(publisher.daemon(role, name).running("source-" + name))

            publisher.command("peer-create-zone", "identity-cli", "-C", ZONE)
            authority = read_zone_key(harness, "peer-zone-key",
                                      publisher.command("peer-get-zone", "identity-cli", "-d", "-e", ZONE, "-q"))
            import_group(harness, publisher.command, "peer-import", peer_contract.LABEL, PEER_RECORDS)
            source_monitor = publisher.monitor("source-monitor")
            with (reader.relay(trace.warm_reader, connected=trace.connection_observer("warm")),
                  reader.daemon("dht", "dht").running("requester-dht")):
                warm_monitor = reader.monitor("warm-requester-monitor")
                original = connect_peers(c, rs, "peer-offer")
                row["peer_hellos"] = {"warm": {node: hello.stdout for node, hello in original.items()}}
                verify_peer_route(c, rs, "peer-offer")
                zonemaster = publisher.daemon("zonemaster", "zonemaster", config=publisher.configs.publisher)
                with ExitStack() as local_services:
                    with zonemaster.running("source-publisher"):
                        local_services.enter_context(publisher.daemon("service", "gns").running("source-gns"))
                        trace.wait("the original PUT arriving at the requester", lambda: trace.warm_hops is not None)
                        harness.check("peer-put-observed", trace.warm_hops > 0, {"hops": trace.warm_hops})
                        wait_for_cache(lambda name, _label, kind: publisher.query(name, ZONE, kind),
                                       tuple((peer_contract.LABEL, record.kind, record.value) for record in PEER_RECORDS))
                    local = publisher.query("peer-source-local", ZONE).splitlines(keepends=True)
                    harness.check("peer-source-exact-local", sorted(local) == sorted(peer_answers(PEER_RECORDS)))
                for monitor in (source_monitor, warm_monitor):
                    harness.capture_images(monitor, peer_contract.IMAGE_PHASES[0])
                harness.finish(warm_monitor, require_stop=True)

            with (reader.relay(trace.cold_reader, connected=trace.connection_observer("cold")),
                  reader.daemon("dht", "dht").running("requester-dht-restarted"),
                  reader.daemon("service", "gns", config=reader.configs.public_resolver).running("requester-gns")):
                cold_monitor = reader.monitor("cold-requester-monitor")
                trace.begin(Round.ISOLATED)
                isolated = reader.query("peer-isolated", authority, duration="2 s", expected=3)
                trace.wait("the restarted requester's own GET", lambda: trace.lookups and trace.local_get)
                harness.check("peer-isolated-miss", isolated == b"" and trace.result is None)

                trace.begin(Round.CONNECTED)
                restarted = connect_peers(c, rs, "peer-reoffer")
                row["peer_hellos"]["restarted"] = {node: hello.stdout for node, hello in restarted.items()}
                harness.check("peer-requester-identity-preserved",
                              original[reader.name].identity == restarted[reader.name].identity)
                harness.check("peer-source-identity-preserved",
                              original[publisher.name].identity == restarted[publisher.name].identity)
                verify_peer_route(c, rs, "peer-reoffer")
                remote = reader.query("peer-remote", authority, duration="12 s", timeout=15)
                harness.check("peer-remote-public-only", remote == b"".join(peer_answers(
                    record for record in PEER_RECORDS if record.public)))
                trace.wait("the monitored request, remote GET and exact result",
                           lambda: (trace.local_get and trace.source_hops is not None
                                    and trace.monitored_result and trace.result is not None))
                harness.check("peer-source-remote-get", trace.source_hops > 0, {"hops": trace.source_hops})
                harness.check("peer-restarted-result-observed", trace.monitored_result)
                harness.check("peer-remote-exact-block", trace.result in trace.published_blocks,
                              {"query": trace.result.key.hex(), "sha256": trace.result.digest.hex()})
                harness.capture_images(cold_monitor, peer_contract.IMAGE_PHASES[0])
                harness.finish(cold_monitor, require_stop=True)
            harness.finish(source_monitor, require_stop=True)
        harness.check("configuration-unchanged", harness.configurations_unchanged())
        # Both relays and their children have retired; the event sequence is closed.
        witness = output / peer_contract.WITNESS_FILENAME
        with witness.open("xb") as stream:
            stream.write(trace.witness_bytes())
        row["peer_witness"] = artifact(witness, output)
    row["owned_runtime_removed"] = not os.path.lexists(base)
    harness.check("owned-runtime-removed", row["owned_runtime_removed"])
    if images is not None:
        require_images(images, row, peer_contract.daemon_roles(source), participants, peer_contract.IMAGE_PHASES,
                       trace_commands=True)


def peer_answers(records):
    return tuple((record.value + "\n").encode("ascii") for record in records)


def connect_peers(c, rs, label):
    rust_hello = read_hello(rs.harness, rs.argv("dht-hello"), ipv4_endpoint=True, env=rs.environment,
                           label=label + "-rust-hello")
    c_hello = read_hello(c.harness, c.argv("dht-hello"), env=c.environment, label=label + "-c-hello")
    c.harness.check(label + "-distinct-peers", c_hello.identity != rust_hello.identity)
    c.command(label, "dht-hello", rust_hello.url)
    return {"c": c_hello, "rust": rust_hello}


def verify_peer_route(c, rust, label):
    # C can dial the signed Rust endpoint. A fresh C GET establishes the
    # return route even when C still has the same target after Rust restarted.
    # Keep TEST traffic on the normal DHT socket, outside the GNS relays.
    harness = rust.harness
    monitor = harness.start(label + "-route-monitor", [*rust.argv("dht-monitor"), *TEST_MONITOR_ARGS],
                            env=rust.environment, watch=True)

    def lookup(node, key):
        return node.command(label + "-route-get", "dht-get", *get_arguments(key), timeout=5).stdout

    monitored_miss(c, rust, monitor, new_key(), lookup=lookup,
                   miss=label + "-route-miss", observed=label + "-route-observed")
    harness.capture_images(monitor, peer_contract.IMAGE_PHASES[0])
    harness.finish(monitor, require_stop=True)


def bind_statistics_watch_build(output, report, source, statistics):
    source = source.resolve(strict=True)
    if source.name != "build-result.json" or source.parent.name != "C-to-Rust":
        raise ValueError("expected the original C-to-Rust STATISTICS WATCH Rust build result")
    raw = read_bounded(source, MAX_CARGO_LOG)
    build = json.loads(raw)
    actual = {"path": str(statistics), "sha256": sha256(statistics)}
    if (not isinstance(build, dict) or type(build.get("exit_code")) is not int or build["exit_code"] != 0
            or build.get("binary") != actual):
        raise ValueError("GNS STATISTICS binary differs from the original WATCH build")
    retained = output / STATISTICS_WATCH_BUILD
    with retained.open("xb") as stream:
        stream.write(raw)
    digest = sha256_bytes(raw).hexdigest()
    report["statistics_watch_build"] = {"path": retained.name, "sha256": digest}
    return {source: digest, retained: digest, statistics: actual["sha256"]}


def bind_native_rust_build(output, report, source, logs, lockfile):
    """Retain the existing build whose actors are used by the peer comparison."""
    if source.is_symlink() or not source.is_file() or source.name != "build-result.json":
        raise ValueError("expected the original GNS native build result")
    source = source.resolve(strict=True)
    raw = read_bounded(source, MAX_CARGO_LOG)
    build = json.loads(raw)
    if (not isinstance(build, dict) or type(build.get("schema")) is not int or build["schema"] != 1
            or build.get("kind") != "local-gns-lookup-rust-build"
            or type(build.get("exit_code")) is not int or build["exit_code"] != 0
            or build.get("source_revision") != report["source_revision"]
            or not isinstance(build.get("host"), dict) or build["host"].get("system") != "Linux"):
        raise ValueError("GNS native build does not match the comparison source or platform")
    actors = build.get("actors")
    if not isinstance(actors, dict) or actors.keys() != RUST_LOG_TARGETS.keys():
        raise ValueError("GNS native build does not record every Rust actor")
    for role, actor in actors.items():
        log = {"path": str(logs[role].resolve(strict=True)), "sha256": report["rust_build"][role]["sha256"]}
        if (not isinstance(actor, dict) or actor.get("binary") != report["participants"][role]
                or actor.get("cargo_log") != log):
            raise ValueError(f"GNS native build actor differs from the bound inputs: {role}")
    lockfile_digest = sha256(lockfile)
    inputs = build.get("source_inputs")
    if (not isinstance(inputs, dict) or inputs.get("Cargo.lock") != lockfile_digest
            or build.get("lockfile") != {"path": str(lockfile), "sha256": lockfile_digest}):
        raise ValueError("GNS native build lockfile differs from the comparison")
    compiler = source.with_name("rustc-info.txt")
    if compiler.is_symlink() or not compiler.is_file():
        raise ValueError("expected the original GNS native build compiler record")
    info = read_bounded(compiler, MAX_COMPILER_INFO)
    compiler_digest = sha256_bytes(info).hexdigest()
    if not info or build.get("compiler") != {"path": str(compiler), "sha256": compiler_digest}:
        raise ValueError("GNS native build compiler record differs from the build result")

    digests = {lockfile: lockfile_digest}
    for key, original, filename, data, digest in (
        ("rust_native_build", source, "rust-native-build.json", raw, sha256_bytes(raw).hexdigest()),
        ("rust_compiler", compiler, compiler.name, info, compiler_digest),
    ):
        retained = output / filename
        with retained.open("xb") as stream:
            stream.write(data)
        report[key] = {"path": retained.name, "sha256": digest}
        digests.update({original: digest, retained: digest})
    return digests


def run(args, report):
    report["network"] = require_private_network()
    local_profile = args.comparison_profile if args.comparison_profile in (PROFILE, delegation_case.PROFILE) else None
    reference = ReferenceBuild.load(args.reference, REFERENCE_PROFILE, expected_origin=args.expect_origin)
    rust = Programs({role: getattr(args, "rust_" + role.replace("-", "_")).resolve(strict=True)
                     for role in RUST_ROLES} | {"statistics": args.rust_statistics.resolve(strict=True)},
                    {}, official_c=False)
    official = Programs(reference.executables | {"statistics": reference.statistics["service"]},
                        reference.environment, official_c=True)
    participants = {f"{implementation}_{role.replace('-', '_')}": binary
                    for implementation, programs in (("c", official), ("rust", rust))
                    for role, binary in programs.binaries.items()}
    rust_helper = args.rust_helper.resolve(strict=True)
    participants["rust_helper"] = rust_helper
    logs = {role: getattr(args, role + "_build_log") for role in RUST_LOG_TARGETS}
    watch = args.rust_statistics_watch_build
    native = args.rust_native_build
    images, build_digests = None, {}
    peer_capture = args.capture_peer_linux_images
    if peer_capture and not (GNS_PEER_CASES.keys() & report["directions"].keys()):
        raise ValueError("peer GNS image capture needs a direct peer case")
    if peer_capture != (native is not None):
        raise ValueError("only peer GNS image capture requires the original GNS native build")
    if args.capture_linux_images and local_profile is None:
        raise ValueError("local GNS image capture requires a local comparison profile")
    if args.capture_linux_images:
        if (watch is not None) != ("C-to-Rust" in report["directions"]):
            raise ValueError("only a C-to-Rust local GNS direction requires the original STATISTICS WATCH build")
    elif peer_capture and watch is None:
        raise ValueError("peer GNS image capture requires the original STATISTICS WATCH build")
    if args.capture_linux_images or peer_capture:
        if not all(logs.values()):
            raise ValueError("GNS image capture requires each isolated Rust build log")
        build_digests = bind_build_logs(args.output, report, participants, RUST_LOG_TARGETS, logs)
        if watch is not None:
            build_digests.update(bind_statistics_watch_build(args.output, report, watch, participants["rust_statistics"]))
        images = Images(args.output, with_argv=True)
    elif any(logs.values()) or watch is not None:
        raise ValueError("GNS build evidence requires local or peer image capture")
    inputs = reference.bind(args.output, report, participants)
    if native is not None:
        build_digests.update(bind_native_rust_build(args.output, report, native, logs, ROOT / "Cargo.lock"))
    implementations = {"c": official, "rust": rust}
    for direction, (client_role, service_role) in DIRECTIONS.items():
        if direction in report["directions"]:
            with comparison_case(report["directions"], direction) as row:
                compare_direction(args.output / direction, row, implementations[client_role],
                                  implementations[service_role], direction=direction, rust_helper=rust_helper,
                                  local_profile=local_profile, images=images if local_profile else None,
                                  participants=report["participants"])
    for case, source in GNS_PEER_CASES.items():
        if case in report["directions"]:
            with comparison_case(report["directions"], case) as row:
                compare_peer_publication(args.output / case, row, source, rust, official, rust_helper,
                                         images=images if peer_capture else None, participants=report["participants"])
    inputs.verify()
    verify_digests(build_digests)


def add_options(parser):
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="retain both observations of every local GNS daemon")
    parser.add_argument("--capture-peer-linux-images", action="store_true",
                        help="retain direct peer GNS daemons, monitors and short-lived CLI actors")
    parser.add_argument("--rust-native-build", type=Path,
                        help="original native GNS build result used by peer capture")
    parser.add_argument("--rust-statistics-watch-build", type=Path,
                        help="original C-to-Rust STATISTICS WATCH build result used by GNS capture")
    for role in RUST_LOG_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path,
                            help="Cargo JSON messages for the isolated participant build")


if __name__ == "__main__":
    actors = tuple("rust-" + role for role in RUST_ROLES)
    raise SystemExit(comparison_main(__doc__, REFERENCE_PROFILE, run, alternate_profiles=(PROFILE, delegation_case.PROFILE),
                                     actors=(*actors, "rust-statistics", "rust-helper"), select_cases=True,
                                     add_options=add_options))
