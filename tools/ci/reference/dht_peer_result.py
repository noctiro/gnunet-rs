"""Verify retained TEST-block transfers between the two direct IPv4 DHTs."""

from pathlib import Path
import re

from reference.daemon_compare.dht_contract import (
    HELLO, RUNTIME_PREFIX, TEST_KEY, CacheMode, configuration,
    get_arguments, put_arguments, dht_daemon_roles, test_get_line, test_result,
)
from reference.daemon_compare.dht_observations import PEER_DIRECTIONS, PEER_PORTS, test_block_line

from campaign_artifacts import retained_bytes


PROFILE = "DHT direct IPv4 peers"
MONITOR_ARGS = ["-t", "8", "-T", "30 s"]
MAX_COMMANDS = 512
CLIENT_ROLES = {"get": "client", "put": "put", "hello": "hello", "monitor": "monitor",
                "offer-peer-hello": "hello", "reoffer-peer-hello": "hello"}


def daemon_roles(side):
    direction = next(direction for direction, (_, destination) in PEER_DIRECTIONS.items() if side == destination)
    return dht_daemon_roles(direction)


class Node:
    def __init__(self, directory, side, row, participants, images):
        self.directory = directory / side
        self.side = side
        self.client = "rust" if side == "c" else "c"
        self.participants = participants
        self.config = row.get("configuration")
        runtime, uid = row.get("owned_runtime"), row.get("owned_uid")
        if (not isinstance(runtime, str) or Path(runtime).parent != Path("/tmp")
                or not Path(runtime).name.startswith(RUNTIME_PREFIX)
                or not isinstance(self.config, dict) or self.config.get("path") != "dht.conf"
                or type(uid) is not int or uid <= 0 or row.get("owned_runtime_removed") is not True):
            raise ValueError(f"invalid private DHT peer configuration: {side}")
        self.runtime, self.uid = runtime, uid
        if self.read(self.config["path"], self.config.get("sha256")) != configuration(
                Path(runtime), PEER_PORTS[side], CacheMode.HEAP).encode("utf-8"):
            raise ValueError(f"wrong direct IPv4 heap configuration: {side}")
        self.commands = row.get("commands")
        if (not isinstance(self.commands, list) or not 0 < len(self.commands) <= MAX_COMMANDS
                or any(not isinstance(command, dict) for command in self.commands)):
            raise ValueError(f"missing or excessive DHT peer commands: {side}")
        self.logs = {}
        for index, command in enumerate(self.commands):
            name = command.get("stdout")
            if not isinstance(name, str) or name in self.logs:
                raise ValueError(f"missing or repeated DHT peer command output: {side}")
            self.logs[name] = index

        self.config_path = None
        roles = daemon_roles(side)
        if images is not None and row.get("linux_image_capture") != {"status": "matched", "matched": roles}:
            raise ValueError(f"incomplete DHT peer image capture: {side}")
        self.epochs = {}
        for name, role in roles.items():
            self.epochs[name] = self.daemon(name, role, row.get("checks"), images)
        if (sorted(self.epochs, key=self.epochs.__getitem__) != list(roles)
                or len({self.commands[index]["pid"] for index in self.epochs.values()}) != len(roles)):
            raise ValueError(f"missing distinct original and restarted DHT peers: {side}")
        for index, command in enumerate(self.commands):
            name = command.get("name")
            if name not in roles:
                self.client_command(index, name, command)
        self.pids = {command["pid"] for command in self.commands}
        if len(self.pids) != len(self.commands):
            raise ValueError(f"reused original DHT process: {side}")

    def read(self, name, digest):
        return retained_bytes(self.directory, name, digest, 16_384, PROFILE)

    def actor(self, role):
        actor = self.participants.get(role)
        program = actor.get("path") if isinstance(actor, dict) else None
        if not isinstance(program, str) or not Path(program).is_absolute():
            raise ValueError(f"missing DHT peer actor: {role}")
        return actor

    def command(self, index, name, role, args, daemon):
        row = self.commands[index]
        argv = row.get("argv")
        pid = row.get("pid")
        if (not isinstance(argv, list) or len(argv) < 5 or not isinstance(argv[2], str)
                or not Path(argv[2]).is_absolute() or ".." in Path(argv[2]).parts
                or Path(argv[2]).parts[-3:] != (self.directory.parent.name, self.side, self.config["path"])
                or self.config_path not in (None, argv[2])
                or argv != [self.actor(role)["path"], "-c", argv[2], "-L", "ERROR", *args]
                or row.get("configuration") != self.config or row.get("name") != name
                or row.get("stdout") != f"{index + 1:02d}-{name}.stdout"
                or row.get("stderr") != f"{index + 1:02d}-{name}.stderr"
                or row.get("one_shot") is not (not daemon) or row.get("diagnostic") is not False
                or row.get("owned_process_group") is not True or type(pid) is not int or pid <= 0
                or type(row.get("exit_code")) is not int or row["exit_code"] != 0
                or any(key in row for key in ("launch_failure", "interrupted", "forced_kill",
                                              "forced_cleanup", "deferred_signals", "inherited_fds", "stdin"))
                or (row.get("stop_signal") != "SIGTERM" or "timed_out" in row if daemon else
                    row.get("timed_out") is not False or "stop_signal" in row)):
            raise ValueError(f"invalid DHT peer command: {self.side}/{name}")
        self.config_path = argv[2]
        return row

    def client_command(self, index, name, command):
        argv = command.get("argv")
        if not isinstance(argv, list) or name not in CLIENT_ROLES:
            raise ValueError(f"unexpected DHT peer command: {self.side}/{name}")
        args = argv[5:]
        if name in ("get", "put"):
            if len(args) < 3 or not isinstance(args[2], str) or TEST_KEY.fullmatch(args[2]) is None:
                raise ValueError(f"invalid DHT peer command key: {self.side}/{name}")
            if name == "get":
                expected = get_arguments(args[2])
            else:
                if len(args) < 11 or not isinstance(args[10], str) or re.fullmatch("[a-f0-9]{32}", args[10]) is None:
                    raise ValueError(f"invalid DHT peer command block: {self.side}")
                expected = put_arguments(args[2], args[10])
        elif name == "hello":
            expected = []
        elif name == "monitor":
            expected = MONITOR_ARGS
        else:
            if (self.side != "c" or len(args) != 1 or not isinstance(args[0], str) or not args[0].isascii()
                    or HELLO.fullmatch((args[0] + "\n").encode()) is None):
                raise ValueError(f"invalid DHT peer command offer: {self.side}")
            expected = args
        if any(phase in command for phase in ("ready_images", "pre_stop_images")):
            raise ValueError(f"unexpected DHT peer client image: {self.side}/{name}")
        self.command(index, name, f"{self.client}_{CLIENT_ROLES[name]}", expected, name == "monitor")

    def daemon(self, name, role, checks, images):
        matches = [i for i, command in enumerate(self.commands) if command.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"missing or repeated DHT peer daemon: {self.side}/{name}")
        index, = matches
        command = self.command(index, name, role, (), True)
        observed = [check.get("observation") for check in checks if check.get("name") == f"{name}-owns-listener"]
        pid = command["pid"]
        if observed != [{"pid": pid, "uid": self.uid}]:
            raise ValueError(f"unbound original DHT peer daemon: {self.side}/{name}")
        if images is not None:
            before, after = (command.get(phase) for phase in ("ready_images", "pre_stop_images"))
            if not isinstance(before, dict) or before != after or before.get("argv") != command["argv"]:
                raise ValueError(f"changed original DHT peer daemon image: {self.side}/{name}")
            images.require_snapshot(before, self.actor(role))
        return index

    def log(self, key, name, role, args=(), *, daemon=False):
        if not isinstance(key, str) or key not in self.logs:
            raise ValueError(f"missing DHT peer transcript: {self.side}/{name}")
        index = self.logs[key]
        row = self.command(index, name, f"{self.client}_{role}", args, daemon)
        return index, self.read(key, row.get("stdout_sha256"))

    def hello(self, log):
        index, raw = self.log(log, "hello", "hello")
        hello = HELLO.fullmatch(raw)
        if hello is None:
            raise ValueError(f"invalid DHT peer HELLO: {self.side}")
        if self.side == "rust":
            address = rb"ip\+udp=127\.0\.0\.1(?:%3[Aa]|:)" + str(PEER_PORTS[self.side]).encode("ascii")
            if re.fullmatch(address, hello[4] or b"") is None:
                raise ValueError("Rust DHT peer HELLO did not offer its original endpoint")
        return index, hello[1], raw[:-1].decode("ascii")

    def monitor(self, log):
        index, raw = self.log(log, "monitor", "monitor", MONITOR_ARGS, daemon=True)
        return index, raw.splitlines()

    def operations(self, role, key):
        path = self.actor(f"{self.client}_{role}")["path"]
        return [i for i, row in enumerate(self.commands)
                if isinstance(argv := row.get("argv"), list) and argv[:1] == [path] and key in argv[5:]]


def watched(lines, marker, format_line):
    for line in lines:
        if line.startswith(marker):
            index = line[len(marker):].partition(b" ")[0].removesuffix(b":")
            if index.isdigit() and len(index) <= 4 and line == format_line(int(index)).encode("ascii"):
                return True
    return False


def require_transfer(transfer, publisher, requester, nodes):
    key, data = transfer.get("key"), transfer.get("data")
    if (not isinstance(key, str) or TEST_KEY.fullmatch(key) is None
            or not isinstance(data, str) or re.fullmatch("[a-f0-9]{32}", data) is None):
        raise ValueError("invalid original DHT peer TEST block")
    put, _ = publisher.log(transfer.get("put"), "put", "put", put_arguments(key, data))
    source_monitor, source_lines = publisher.monitor(transfer.get("source_monitor"))
    warm_monitor, warm_lines = requester.monitor(transfer.get("warm_monitor"))
    requester_monitor, requester_lines = requester.monitor(transfer.get("requester_monitor"))
    if (not watched(warm_lines, b"PUT ", lambda i: test_block_line(f"PUT {i}", key, data))
            or not watched(source_lines, b"GET #", lambda i: test_get_line(i, key))
            or not watched(requester_lines, b"RESPONSE #", lambda i: test_block_line(f"RESPONSE #{i}", key, data))):
        raise ValueError("DHT peer transfer lacks the original monitor PUT, GET or RESULT")
    source_gets = publisher.operations("client", key)
    source_restarted = publisher.epochs["dht-restarted"]
    source_epoch = source_monitor < source_restarted if publisher.side == "c" else source_restarted < put
    if (publisher.operations("put", key) != [put] or requester.operations("put", key)
            or not source_gets or not publisher.epochs["dht"] < put < min(source_gets)
            or max(source_gets) >= source_monitor or not source_epoch):
        raise ValueError("DHT peer result could come from a local GET or a repeat PUT")
    _, original = publisher.log(publisher.commands[source_gets[-1]]["stdout"], "get", "client", get_arguments(key))
    if original != test_result(data):
        raise ValueError("DHT peer publisher did not retain the original block")

    before, identity, _ = requester.hello(transfer.get("before_hello"))
    after, restarted, _ = requester.hello(transfer.get("after_hello"))
    advertised, _, url = nodes["rust"].hello(transfer.get("advertised_hello"))
    offer, _ = nodes["c"].log(transfer.get("offer"), "reoffer-peer-hello", "hello", [url])
    miss, empty = requester.log(transfer.get("miss"), "get", "client", get_arguments(key))
    hit, exact = requester.log(transfer.get("hit"), "get", "client", get_arguments(key))
    after_reoffer = (requester_monitor < offer < hit and source_monitor < advertised if requester.side == "c"
                     else source_monitor < offer and advertised == after)
    if (identity != restarted or empty or exact != test_result(data)
            or not requester.epochs["dht"] < before < warm_monitor < requester.epochs["dht-restarted"]
            < after < miss < requester_monitor < hit or not after_reoffer):
        raise ValueError("DHT peer result did not follow isolated restart and reoffer")
    return key, identity, offer


def require_dht_peer_result(directory, row, report, images):
    participants, network = report.get("participants"), report.get("network")
    if (directory.is_symlink() or not isinstance(participants, dict) or not isinstance(network, dict)
            or any(type(network.get(key)) is not int or network[key] <= 0 for key in ("netns", "parent_netns"))
            or network["netns"] == network["parent_netns"]):
        raise ValueError("missing original private DHT peer network or actors")
    if row["nodes"].keys() != PEER_PORTS.keys():
        raise ValueError("wrong original DHT peer topology")
    nodes = {side: Node(directory, side, node, participants, images) for side, node in row["nodes"].items()}
    c, rust = nodes["c"], nodes["rust"]
    if c.runtime == rust.runtime or c.uid != rust.uid or c.pids & rust.pids:
        raise ValueError("DHT peers do not have separate original owners")
    transfers = row.get("transfers")
    if (not isinstance(transfers, dict) or transfers.keys() != PEER_DIRECTIONS.keys()
            or any(not isinstance(row, dict) for row in transfers.values())):
        raise ValueError("missing bidirectional DHT peer transfers")
    first, second = (require_transfer(transfers[direction], nodes[publisher], nodes[requester], nodes)
                     for direction, (publisher, requester) in PEER_DIRECTIONS.items())
    if any(a == b for a, b in zip(first, second, strict=True)):
        raise ValueError("DHT peer directions reused a key, identity or reoffer")
