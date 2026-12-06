"""Exercise the retained direct IPv4 DHT peer artifacts without running peers."""

import hashlib
from itertools import count
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dht_peer_result import require_dht_peer_result
from retained_linux_images import RetainedLinuxImages
from reference.daemon_compare.dht_contract import (
    CacheMode, configuration, get_arguments, put_arguments, dht_daemon_roles,
    test_get_line as get_line, test_result as result_bytes,
)
from reference.daemon_compare.dht_observations import PEER_PORTS, test_block_line as block_line
from reference.daemon_compare.profiles import DHT_PEERS
from reference.linux_image_mappings import STORE


def retain(directory, name, raw):
    (directory / name).write_bytes(raw)
    return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}


class Peer:
    def __init__(self, output, row, participants, side, port, identity, pids):
        self.directory = output / DHT_PEERS / side
        self.directory.mkdir(parents=True)
        self.side, self.port, self.identity, self.pids = side, port, identity, pids
        self.client = "rust" if side == "c" else "c"
        self.participants = participants
        runtime = f"/tmp/gn-dht-fixture-{side}"
        self.config = self.directory / "dht.conf"
        self.ref = retain(self.directory, self.config.name, configuration(runtime, port, CacheMode.HEAP).encode())
        self.commands, self.checks = [], []
        direction = {"c": "Rust-to-C", "rust": "C-to-Rust"}[side]
        self.daemons = dht_daemon_roles(direction)
        row.update(configuration=self.ref, commands=self.commands, checks=self.checks, cleanup_errors=[],
                   owned_runtime=runtime, owned_uid=1000, owned_runtime_removed=True,
                   linux_image_capture={"status": "matched", "matched": self.daemons})

    def check(self, name, observation=None):
        row = {"name": name, "passed": True}
        if observation is not None:
            row["observation"] = observation
        self.checks.append(row)

    def command(self, name, role, args=(), raw=b"", *, daemon=False):
        stem = f"{len(self.commands) + 1:02d}-{name}"
        stdout = retain(self.directory, stem + ".stdout", raw)
        stderr = retain(self.directory, stem + ".stderr", b"")
        actor = self.participants[role]
        argv = [actor["path"], "-c", str(self.config), "-L", "ERROR", *args]
        record = {"name": name, "argv": argv, "pid": next(self.pids), "configuration": self.ref,
                  "owned_process_group": True, "one_shot": not daemon, "diagnostic": False, "exit_code": 0}
        for stream, ref in (("stdout", stdout), ("stderr", stderr)):
            record[stream], record[stream + "_sha256"] = ref["path"], ref["sha256"]
        self.commands.append(record)
        if daemon:
            record["stop_signal"] = "SIGTERM"
        else:
            record.update(timed_out=False, elapsed_seconds=.001)
            self.check(name + "-exit", {"actual": 0, "expected": 0})
        return record

    def start_daemon(self, name):
        role = self.daemons[name]
        record = self.command(name, role, daemon=True)
        actor = self.participants[role]
        digest = actor["sha256"]
        binary = {"path": f"{STORE}/{digest}", "sha256": digest}
        snapshot = {"argv": record["argv"].copy(), "binary": binary, "loaded_files": {},
                    "mapped_files": [{"mapped_path": actor["path"], "artifact": binary,
                                      "device": [0, 42], "inode": int(digest[:8], 16)}]}
        record.update(ready_images=snapshot, pre_stop_images=snapshot)
        self.check(name + "-owns-listener", {"pid": record["pid"], "uid": 1000})
        self.check(name + "-listening")

    def stop_daemon(self, name):
        self.check(name + "-graceful-exit", {"actual": 0, "expected": 0})
        self.check(name + "-stopped-on-request")
        self.check(name + "-socket-removed")

    def hello(self):
        serial = len(self.commands) + 1
        url = f"gnunet://hello/{self.identity}/{'A' * 102}0/{123456 + serial}"
        if self.side == "rust":
            url += f"?ip+udp=127.0.0.1%3A{self.port}"
        record = self.command("hello", f"{self.client}_hello", raw=(url + "\n").encode())
        self.check("public-hello-url")
        if self.side == "rust":
            self.check("advertised-loopback-endpoint")
        return record["stdout"], url

    def offer(self, name, url):
        return self.command(name, f"{self.client}_hello", [url])["stdout"]

    def put(self, key, data):
        return self.command("put", f"{self.client}_put", put_arguments(key, data))["stdout"]

    def lookup(self, name, key, data=None):
        raw = b"" if data is None else result_bytes(data)
        record = self.command("get", f"{self.client}_client", get_arguments(key), raw=raw)
        self.check(name, {"key": key, "stdout": record["stdout"]})
        return record["stdout"]

    def monitor(self, *lines):
        raw = "".join(line + "\r\n" for line in lines).encode()
        return self.command("monitor", f"{self.client}_monitor", ["-t", "8", "-T", "30 s"], raw, daemon=True)["stdout"]

    def watch(self, name, line, *other):
        expected = [line, *other] if other else line
        self.check(name, {"actual_line": line + "\r", "expected": expected})

    def stop_monitor(self):
        self.check("monitor-graceful-exit", {"actual": 0, "expected": 0})
        self.check("monitor-stopped-on-request")


def direct_peer_fixture(output, row, participants):
    store = output / STORE
    store.mkdir(exist_ok=True)
    for side in ("c", "rust"):
        names = ("client", "hello", "monitor", "put", "service", "pils")
        for name in names + (("statistics",) if side == "c" else ()):
            role = f"{side}_{name}"
            actor = participants.setdefault(role, {"path": f"/private/actors/{side}/{name}"})
            raw = role.encode()
            digest = hashlib.sha256(raw).hexdigest()
            retain(store, digest, raw)
            actor["sha256"] = digest

    def key(letter):
        return letter * 102 + "0"

    pids = count(500)
    c, rust = (Peer(output, row["nodes"][side], participants, side, PEER_PORTS[side], letter * 51 + "0", pids)
               for side, letter in (("c", "B"), ("rust", "D")))
    for peer in (c, rust):
        for name in peer.daemons:
            if name not in {"dht", "dht-restarted"}:
                peer.start_daemon(name)
        peer.start_daemon("dht")

    _, url = rust.hello()
    c.hello()
    rust.check("distinct-peer-identities")
    initial = ((c, rust, key("E"), "ab" * 16), (rust, c, key("F"), "bc" * 16))
    for publisher, requester, block, data in initial:
        publisher.put(block, data)
        publisher.lookup("local-test-block", block, data)
        requester.lookup("isolated-cache-miss", block)
    c.offer("offer-peer-hello", url)
    for _, requester, block, data in reversed(initial):
        requester.lookup("remote-test-block", block, data)

    transfers = (
        ("C-to-Rust", c, rust, key("G"), "de" * 16, key("J"), key("K"), key("M")),
        ("Rust-to-C", rust, c, key("H"), "ef" * 16, key("N"), key("P"), key("Q")),
    )
    row["transfers"] = {}
    for direction, publisher, requester, block, data, warm_marker, source_marker, requester_marker in transfers:
        before, _ = requester.hello()
        warm_get = get_line(0, warm_marker)
        warm_put = block_line("PUT 1", block, data)
        warm = requester.monitor(warm_get, warm_put)
        publisher.lookup("empty-query", warm_marker)
        requester.watch("observed-get", warm_get)
        put = publisher.put(block, data)
        requester.watch("monitor-notification", warm_put)
        requester.check("observed-put", {"actual_line": warm_put, "expected": warm_put})
        requester.stop_monitor()
        publisher.lookup("peer-result-source-cache", block, data)

        source_get = get_line(0, source_marker)
        remote_get = get_line(1, block)
        source = publisher.monitor(source_get, remote_get)
        publisher.lookup("empty-query", source_marker)
        publisher.watch("observed-get", source_get)

        requester.stop_daemon("dht")
        requester.start_daemon("dht-restarted")
        after, url = requester.hello()
        requester.check("peer-result-same-requester")
        miss = requester.lookup("peer-result-restarted-cache-miss", block)

        requester_get = get_line(0, requester_marker)
        response = block_line("RESPONSE #1", block, data)
        destination = requester.monitor(requester_get, response)
        requester.lookup("empty-query", requester_marker)
        requester.watch("observed-get", requester_get)
        advertised, url = (after, url) if requester is rust else rust.hello()
        offer = c.offer("reoffer-peer-hello", url)
        hit = requester.lookup("peer-result-exact-block", block, data)
        publisher.watch("peer-result-monitor-notification", remote_get,
                        get_line(1, source_marker), get_line(1, requester_marker))
        publisher.check("peer-result-remote-get", {"line": remote_get})
        requester.watch("peer-result-monitor-notification", response,
                        get_line(1, requester_marker), get_line(1, block))
        requester.check("peer-result-monitor-response", {"line": response})
        requester.stop_monitor()
        publisher.stop_monitor()
        row["transfers"][direction] = {
            "key": block, "data": data, "put": put, "before_hello": before, "after_hello": after,
            "advertised_hello": advertised, "offer": offer, "miss": miss, "hit": hit,
            "warm_monitor": warm, "source_monitor": source, "requester_monitor": destination,
        }

    for peer in (c, rust):
        peer.stop_daemon("dht-restarted")
        for name in reversed(peer.daemons):
            if name not in {"dht", "dht-restarted"}:
                peer.stop_daemon(name)
        peer.check("configuration-unchanged")
        peer.check("owned-runtime-removed")


class DhtPeerResultTests(unittest.TestCase):
    def setUp(self):
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = self.output / DHT_PEERS
        self.row = {"nodes": {"c": {}, "rust": {}}}
        self.report = {"participants": {}, "network": {"parent_netns": 123, "netns": 456}}
        direct_peer_fixture(self.output, self.row, self.report["participants"])
        self.transfer = self.row["transfers"]["C-to-Rust"]

    def validate(self):
        require_dht_peer_result(self.case, self.row, self.report, RetainedLinuxImages(self.output))

    def command(self, side, **matches):
        return next(command for command in self.row["nodes"][side]["commands"]
                    if all(command.get(field) == value for field, value in matches.items()))

    def change_stdout(self, side, label, change):
        name = self.transfer[label]
        command = self.command(side, stdout=name)
        directory = self.case / side
        affected = retain(directory, name, change((directory / name).read_bytes()))
        command["stdout_sha256"] = affected["sha256"]

    def test_accepts_two_peer_restarts_and_exact_transfers(self):
        self.validate()

    def test_green_checks_cannot_replace_the_raw_monitor_result(self):
        self.change_stdout("rust", "requester_monitor", lambda raw: raw.replace(b"RESPONSE", b"NO RESULT"))
        with self.assertRaisesRegex(ValueError, "lacks the original monitor PUT, GET or RESULT"):
            self.validate()

    def test_cannot_use_original_hello_for_post_restart_offer(self):
        old_hello = self.transfer["before_hello"]
        self.transfer["advertised_hello"] = old_hello
        offer = self.command("c", stdout=self.transfer["offer"])
        offer["argv"][-1] = (self.case / "rust" / old_hello).read_text().rstrip("\n")
        with self.assertRaisesRegex(ValueError, "did not follow isolated restart and reoffer"):
            self.validate()

    def test_rejects_wrong_endpoint_even_with_matching_offer(self):
        original = str(PEER_PORTS["rust"]).encode()
        replacement = str(PEER_PORTS["c"]).encode()
        self.change_stdout("rust", "advertised_hello", lambda raw: raw.replace(original, replacement))
        offer = self.command("c", stdout=self.transfer["offer"])
        offer["argv"][-1] = offer["argv"][-1].replace(original.decode(), replacement.decode())
        with self.assertRaisesRegex(ValueError, "did not offer its original endpoint"):
            self.validate()

    def test_restarted_daemon_cannot_reuse_the_original_listener_pid(self):
        earlier = self.command("rust", name="dht")["pid"]
        self.command("rust", name="dht-restarted")["pid"] = earlier
        checks = self.row["nodes"]["rust"]["checks"]
        next(check for check in checks if check["name"] == "dht-restarted-owns-listener")["observation"]["pid"] = earlier
        with self.assertRaisesRegex(ValueError, "missing distinct original and restarted DHT peers"):
            self.validate()

    def test_rejects_source_get_that_could_explain_the_remote_observation(self):
        commands = self.row["nodes"]["c"]["commands"]
        monitor = self.command("c", stdout=self.transfer["source_monitor"])
        local_get = commands[commands.index(monitor) + 1]
        local_get["argv"][5:] = get_arguments(self.transfer["key"])
        with self.assertRaisesRegex(ValueError, "could come from a local GET or a repeat PUT"):
            self.validate()

    def test_rejects_substituted_daemon_image(self):
        digest = self.report["participants"]["c_service"]["sha256"]
        retain(self.output / STORE, digest, b"substituted daemon")
        with self.assertRaisesRegex(ValueError, "invalid retained Linux process image"):
            self.validate()
