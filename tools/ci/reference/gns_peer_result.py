"""Check the retained direct IPv4 DHT evidence for one mixed GNS direction."""

import configparser
from pathlib import Path
import re

from reference.daemon_compare import gns_dht_wire as wire
from reference.daemon_compare.dht_contract import ALPHABET, HELLO
from reference.daemon_compare.gns_local_contract import CONFIGURATIONS, ZONE
from reference.daemon_compare.gns_peer import MAX_WITNESS_BYTES, replay_witness
from reference.daemon_compare.gns_peer_contract import (
    DHT_CLIENT_CONFIG, GNS_PEER_CASES, IMAGE_PHASES, LABEL, PRIVATE_ADDRESS, PUBLIC_ADDRESS,
    PUBLIC_RESOLVER_CONFIG, RELAY_SOCKET, WITNESS_FILENAME, daemon_roles,
)
from reference.daemon_compare.gns_query_output import MAX_LOOKUP_OUTPUT, lookup_answers

from campaign_artifacts import retained_bytes


PROFILE = "GNS direct peer"
SERVICE_CONFIG = CONFIGURATIONS["service"]
ZONE_KEY = re.compile(rb"[" + ALPHABET + rb"]{58}\n")
IPV4_ADDRESS = re.compile(rb"ip\+udp=127\.0\.0\.1(?:%3[Aa]|:)([0-9]{1,5})")
MAX_COMMANDS = 512
MAX_TRANSCRIPT_BYTES = 1024 * 1024


def absolute_path(value):
    return isinstance(value, str) and Path(value).is_absolute() and ".." not in Path(value).parts


class Commands:
    """Relate retained command rows and configuration files to the selected actors."""

    def __init__(self, directory, rows, checks, participants, images):
        if (not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows)
                or len(rows) > MAX_COMMANDS
                or not isinstance(participants, dict)):
            raise ValueError("missing GNS peer commands or actors")
        self.directory, self.rows, self.checks, self.participants = directory, rows, checks, participants
        self.configurations = {}
        self.images = images
        self.attributed = set()

    def observation(self, name):
        values = [row.get("observation") for row in self.checks if row.get("name") == name]
        if len(values) != 1 or not isinstance(values[0], dict):
            raise ValueError(f"missing or ambiguous GNS peer observation: {name}")
        return values[0]

    def command(self, name, side, role, args=(), *, config=SERVICE_CONFIG, daemon=False, exit_code=0,
                stdout=None, position=None, aliases=()):
        names = (name, *aliases)
        matches = [(i, row) for i, row in enumerate(self.rows)
                   if row.get("name") in names and (position is None or i == position)
                   and (stdout is None or row.get("stdout") == stdout)]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous GNS peer command: {name}")
        index, row = matches[0]
        actor_name = f"{side}_{role}"
        actor = self.participants.get(actor_name)
        program = actor.get("path") if isinstance(actor, dict) else None
        argv = row.get("argv")
        pid = row.get("pid")
        if (not absolute_path(program) or not isinstance(argv, list) or len(argv) < 5
                or not absolute_path(argv[2]) or Path(argv[2]).parts[-3:] != (self.directory.name, side, config)
                or argv != [program, "-c", argv[2], "-L", "ERROR", *args]
                or row.get("one_shot") is not (not daemon) or row.get("diagnostic") is not False
                or row.get("owned_process_group") is not True or type(pid) is not int or pid <= 0
                or type(row.get("exit_code")) is not int or row["exit_code"] != exit_code
                or any(field in row for field in ("launch_failure", "interrupted", "forced_kill",
                                                   "forced_cleanup", "deferred_signals"))
                or (row.get("stop_signal") != "SIGTERM" if daemon else
                    row.get("timed_out") is not False or "stop_signal" in row)):
            raise ValueError(f"invalid GNS peer command: {name}")
        self.configuration(side, config, argv[2], row.get("configuration"))
        if self.images is not None:
            if index in self.attributed:
                raise ValueError(f"GNS peer command instance was reused: {name}")
            self.attributed.add(index)
        return index, row

    def require_capture(self, source, capture):
        daemons = daemon_roles(source)
        if capture != {"status": "matched", "matched": daemons, "unobserved_one_shot": []}:
            raise ValueError("wrong retained GNS peer capture scope")
        by_path = {}
        for key, actor in self.participants.items():
            program = actor.get("path") if isinstance(actor, dict) else None
            if not absolute_path(program) or program in by_path:
                raise ValueError("missing or ambiguous staged GNS peer participants")
            by_path[program] = key
        observed, pids = [], set()
        for index, row in enumerate(self.rows):
            name, argv, pid = (row.get(key) for key in ("name", "argv", "pid"))
            if (not isinstance(name, str) or not name or not isinstance(argv, list) or not argv
                    or not isinstance(argv[0], str) or argv[0] not in by_path
                    or type(pid) is not int or pid <= 0 or pid in pids
                    or type(row.get("one_shot")) is not bool):
                raise ValueError("invalid captured GNS peer process")
            daemon = not row["one_shot"]
            actor = by_path[argv[0]]
            if daemon:
                if daemons.get(name) != actor or type(row.get("exit_code")) is not int or row["exit_code"] != 0:
                    raise ValueError(f"wrong captured GNS peer daemon: {name}")
                observed.append(name)
            pids.add(pid)
            self.require_actor(index, row, self.participants[actor], daemon)
        if observed != list(daemons):
            raise ValueError("wrong captured GNS peer daemon set or order")

    def require_actor(self, index, row, actor, daemon):
        name = row["name"]
        if any(field in row for field in ("inherited_fds", "launch_command")):
            raise ValueError(f"unexpected GNS peer process resources: {name}")
        for channel in ("stdout", "stderr"):
            path = f"{index + 1:02d}-{name}.{channel}"
            if row.get(channel) != path:
                raise ValueError(f"uncorrelated GNS peer command transcript: {name}")
            retained_bytes(self.directory, path, row.get(channel + "_sha256"), MAX_TRANSCRIPT_BYTES, PROFILE)
        if daemon:
            before, after = (row.get(phase) for phase in IMAGE_PHASES)
            if (not isinstance(before, dict) or after != before or before.get("argv") != row["argv"]
                    or "exec_trace" in row or "supervisor_pid" in row):
                raise ValueError(f"unbound original GNS peer daemon image: {name}")
            self.images.require_snapshot(before, actor)
            return
        trace = row.get("exec_trace")
        supervisor = row.get("supervisor_pid")
        if (not isinstance(trace, dict) or type(trace.get("pid")) is not int or trace["pid"] != row["pid"]
                or type(supervisor) is not int or supervisor <= 0 or supervisor == row["pid"]
                or trace.get("program") != actor["path"] or type(trace.get("exit_code")) is not int
                or trace["exit_code"] != row.get("exit_code")):
            raise ValueError(f"uncorrelated original GNS peer CLI execution: {name}")
        phases = trace.get("images")
        if (not isinstance(phases, dict) or phases.keys() != {"executed", "exiting"}
                or not isinstance(phases["executed"], dict) or phases["executed"].get("argv") != row["argv"]):
            raise ValueError(f"unbound original GNS peer CLI image: {name}")
        for image in phases.values():
            self.images.require_snapshot(image, actor)

    def configuration(self, side, name, original, reference):
        key = (side, name)
        if key in self.configurations:
            if self.configurations[key][:2] != (original, reference):
                raise ValueError(f"GNS peer commands disagree on configuration: {side}/{name}")
            return
        if not isinstance(reference, dict) or reference.get("path") != f"{side}/{name}":
            raise ValueError(f"missing original GNS peer configuration: {side}/{name}")
        raw = retained_bytes(self.directory / side, name, reference.get("sha256"), 16_384, PROFILE)
        values = configparser.ConfigParser(interpolation=None)
        try:
            values.read_string(raw.decode("utf-8"))
        except (configparser.Error, UnicodeDecodeError) as error:
            raise ValueError(f"invalid retained GNS peer configuration: {side}/{name}") from error
        self.configurations[key] = (original, reference, values)

    def values(self, side, name=SERVICE_CONFIG):
        return self.configurations[side, name][2]

    def listener(self, name, side, role, *, config=SERVICE_CONFIG, uid=None):
        index, row = self.command(name, side, role, config=config, daemon=True)
        peer = self.observation(name + "-owns-listener")
        if (peer.get("pid") != row["pid"] or type(peer.get("uid")) is not int or peer["uid"] <= 0
                or (uid is not None and peer["uid"] != uid)):
            raise ValueError(f"GNS peer listener was not owned by {name}")
        return index, row["pid"]

    def stdout(self, record, limit):
        return retained_bytes(self.directory, record.get("stdout"), record.get("stdout_sha256"), limit, PROFILE)

    def hello(self, side, stdout, offer):
        if not isinstance(stdout, str):
            raise ValueError("missing original GNS peer HELLO log")
        name = f"{offer}-{side}-hello"
        aliases = ("hello",) if self.images is None else ()
        index, row = self.command(name, side, "dht_hello", stdout=stdout, aliases=aliases)
        first = index
        if self.images is not None:
            while first and self.rows[first - 1].get("name") == name:
                first -= 1
                _, attempt = self.command(name, side, "dht_hello", position=first)
                raw = self.stdout(attempt, 16_384)
                match = HELLO.fullmatch(raw)
                if raw and (side != "rust" or match is None or match[4]):
                    raise ValueError(f"GNS peer HELLO command ignored a prior result: {name}")
        raw = self.stdout(row, 16_384)
        match = HELLO.fullmatch(raw)
        if match is None:
            raise ValueError("invalid retained GNS peer HELLO")
        return first, index, match, raw[:-1].decode("ascii")


def configured_nodes(commands, source, reader):
    runtimes, ports = {}, {}
    try:
        for side in (source, reader):
            values = commands.values(side)
            runtime = values["PATHS"]["GNUNET_USER_RUNTIME_DIR"]
            if not absolute_path(runtime) or Path(runtime).name != side:
                raise ValueError("invalid private GNS peer runtime")
            runtimes[side] = Path(runtime)
            ports[side] = values["dhtu-ip"].getint("UDP_PORT")
            if (not 0 < ports[side] <= 65535 or not values["dhtu-ip"].getboolean("ENABLED")
                    or values["dhtu-gnunet"].getboolean("ENABLED") or values["dhtcache"]["DATABASE"] != "heap"
                    or values["dht"]["UNIXPATH"] != str(runtimes[side] / "dht.sock")):
                raise ValueError("GNS peer configuration did not select an independent direct-IP heap DHT")
        if ports[source] == ports[reader] or runtimes[source].parent != runtimes[reader].parent:
            raise ValueError("GNS peers do not have independent endpoints in the same private run")
        for side, name in ((source, DHT_CLIENT_CONFIG), (reader, DHT_CLIENT_CONFIG),
                           (reader, PUBLIC_RESOLVER_CONFIG)):
            if commands.values(side, name)["dht"]["UNIXPATH"] != str(runtimes[side] / RELAY_SOCKET):
                raise ValueError("GNS peer actor did not point at the peer witness relay")
        public = commands.values(reader, PUBLIC_RESOLVER_CONFIG)
        primary = commands.values(reader)
        if (public["gns"]["UNIXPATH"] != primary["gns"]["UNIXPATH"]
                or not public["namecache"].getboolean("DISABLE")):
            raise ValueError("cold GNS resolver did not use the observed socket with NAMECACHE disabled")
    except (configparser.Error, KeyError) as error:
        raise ValueError("incomplete direct-IP GNS peer configuration") from error
    return ports["rust"]


def require_relay_peers(trace, commands, uid, endpoints):
    """Match every observed frame to the processes on its original relay connection."""
    for relay, connection, _direction, kind in trace.frames:
        expected = endpoints.get((relay, kind))
        if expected is None:
            raise ValueError(f"GNS peer frame lacks an actor assignment on the {relay} relay")
        peers = trace.connections[relay, connection]
        if any(peer.pid != commands.rows[index]["pid"] or peer.uid != uid
               for peer, index in zip(peers, expected, strict=True)):
            raise ValueError(f"GNS peer relay credentials do not match the {relay} actors")


def require_gns_peer_result(directory, case, row, checks, participants, *, images=None):
    source = GNS_PEER_CASES[case]
    reader = "rust" if source == "c" else "c"
    if directory.is_symlink() or (row.get("publisher"), row.get("requester")) != (source, reader):
        raise ValueError("wrong publisher or requester in GNS peer evidence")
    if row.get("owned_runtime_removed") is not True:
        raise ValueError("original GNS peer runtime was not retired")
    witness = row.get("peer_witness")
    if not isinstance(witness, dict) or witness.get("path") != WITNESS_FILENAME:
        raise ValueError("missing original GNS peer wire witness")
    trace = replay_witness(retained_bytes(directory, WITNESS_FILENAME, witness.get("sha256"),
                                          MAX_WITNESS_BYTES, PROFILE), require_credentials=True)

    uid = row.get("owned_uid")
    if type(uid) is not int or uid <= 0:
        raise ValueError("missing original GNS peer run UID")

    commands = Commands(directory, row.get("commands"), checks, participants, images)
    if images is not None:
        commands.require_capture(source, row.get("linux_image_capture"))
    source_dht, source_pid = commands.listener("source-dht", source, "dht", uid=uid)
    zone, key_log = commands.command("peer-get-zone", source, "identity_cli", ("-d", "-e", ZONE, "-q"))
    key = commands.stdout(key_log, 59)
    if ZONE_KEY.fullmatch(key) is None:
        raise ValueError("missing exact GNS zone key")
    authority = key[:-1].decode("ascii")
    publisher, _ = commands.listener("source-publisher", source, "zonemaster", config=DHT_CLIENT_CONFIG, uid=uid)
    local_gns, _ = commands.listener("source-gns", source, "service", uid=uid)
    warm, warm_pid = commands.listener("requester-dht", reader, "dht", uid=uid)
    cold, cold_pid = commands.listener("requester-dht-restarted", reader, "dht", uid=uid)
    remote_gns, _ = commands.listener("requester-gns", reader, "service", config=PUBLIC_RESOLVER_CONFIG, uid=uid)
    if len({source_pid, warm_pid, cold_pid}) != 3:
        raise ValueError("GNS peer DHT epochs do not have distinct process owners")

    monitor_args = ("-t", "11", "-T", "90 s")
    source_monitor, warm_monitor, cold_monitor = (
        commands.command(label, side, "dht_monitor", monitor_args, config=DHT_CLIENT_CONFIG, daemon=True)[0]
        for label, side in (("source-monitor", source), ("warm-requester-monitor", reader),
                            ("cold-requester-monitor", reader))
    )
    require_relay_peers(trace, commands, uid, {
        ("source", wire.PUT): (publisher, source_dht),
        ("source", wire.MONITOR_GET): (source_monitor, source_dht),
        ("warm", wire.MONITOR_PUT): (warm_monitor, warm),
        ("cold", wire.GET): (remote_gns, cold),
        ("cold", wire.RESULT): (remote_gns, cold),
        ("cold", wire.MONITOR_GET): (cold_monitor, cold),
        ("cold", wire.MONITOR_RESULT): (cold_monitor, cold),
    })

    def lookup(name, side, domain, duration, *, expected=0):
        args = ("--raw", "-T", duration, "-u", f"{LABEL}.{domain}", "-t", "ANY")
        index, log = commands.command(name, side, "client", args, exit_code=expected)
        return index, lookup_answers(commands.stdout(log, MAX_LOOKUP_OUTPUT), official_c=side == "c",
                                     exit_code=expected)

    local, local_answer = lookup("peer-source-local", source, ZONE, "3 s")
    isolated, isolated_answer = lookup("peer-isolated", reader, authority, "2 s", expected=3)
    remote, remote_answer = lookup("peer-remote", reader, authority, "12 s")
    public = f"{PUBLIC_ADDRESS}\n".encode("ascii")
    private = f"{PRIVATE_ADDRESS}\n".encode("ascii")
    if (sorted(local_answer.splitlines(keepends=True)) != sorted((private, public))
            or isolated_answer != b"" or remote_answer != public):
        raise ValueError("retained GNS peer lookup answers disagree with the public/private contract")

    hellos = row.get("peer_hellos")
    if not isinstance(hellos, dict) or hellos.keys() != {"warm", "restarted"}:
        raise ValueError("missing original and restarted GNS peer HELLOs")
    identities, ports, stages = {}, [], []
    for phase, label in (("warm", "peer-offer"), ("restarted", "peer-reoffer")):
        names = hellos[phase]
        if not isinstance(names, dict) or names.keys() != {"c", "rust"}:
            raise ValueError("missing GNS peer HELLO participant")
        _, rust_hello, rust, rust_url = commands.hello("rust", names["rust"], label)
        _, c_hello, c, _ = commands.hello("c", names["c"], label)
        offer, _ = commands.command(label, "c", "dht_hello", (rust_url,))
        for side, identity in (("rust", rust[1]), ("c", c[1])):
            if identities.setdefault(side, identity) != identity:
                raise ValueError("GNS peer identity changed after restart")
        address = IPV4_ADDRESS.fullmatch(rust[4] or b"")
        if c[1] == rust[1] or address is None:
            raise ValueError("expected distinct GNS peers and a loopback IPv4 Rust HELLO")
        ports.append(int(address[1]))
        stages.extend((rust_hello, c_hello, offer))
    rust_port = configured_nodes(commands, source, reader)
    if ports != [rust_port, rust_port]:
        raise ValueError("retained Rust HELLO does not advertise its configured IPv4 endpoint")
    order = (source_dht, zone, publisher, local_gns, local, source_monitor, warm, warm_monitor,
             *stages[:3], cold, remote_gns, cold_monitor, isolated, *stages[3:], remote)
    if not all(before < after for before, after in zip(order, order[1:])):
        raise ValueError("GNS peer commands do not follow the warm, isolated and connected sequence")
    if (commands.observation("peer-put-observed") != {"hops": trace.warm_hops}
            or commands.observation("peer-source-remote-get") != {"hops": trace.source_hops}
            or commands.observation("peer-remote-exact-block") != {
                "query": trace.result.key.hex(), "sha256": trace.result.digest.hex(),
            }):
        raise ValueError("GNS peer summary observations disagree with the retained wire frames")
