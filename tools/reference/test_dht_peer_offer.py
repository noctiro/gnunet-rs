"""A successful HELLO IPC write cannot qualify an isolated pair of DHT peers."""
from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dht_daemons
from daemon_compare.profiles import DHT_PEERS
from daemon_compare.processes import CommandLogs, Harness
from dht.node import Node, NodeSession, Programs, node_session
from dht.operations import Block, monitored_miss, monitored_put, observe_after_gets


def stub_commands(harness, command):
    harness.output.mkdir(parents=True, exist_ok=True)

    def logs(name, argv, *_args, **kwargs):
        harness.serial += 1
        stem = harness.output / f"{harness.serial:02d}-{name}"
        stdout = stem.with_suffix(".stdout")
        stdout.write_bytes(command(name, argv, **kwargs))
        return CommandLogs(stdout, stem.with_suffix(".stderr"))

    return patch.object(harness, "command_logs", logs)


class PeerOffer(unittest.TestCase):
    def test_live_session_records_runtime_ownership_and_removal(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "peer"
            row = {}
            clients = Programs({}, {})
            services = Programs({"service": Path("gnunet-service-dht")}, {})
            with node_session(output, row, clients, services, port=0) as session:
                runtime = session.dht.socket.parent
                self.assertEqual(row["owned_runtime"], str(runtime))
                self.assertEqual(row["owned_uid"], runtime.stat().st_uid)
                self.assertNotIn("owned_runtime_removed", row)
            self.assertFalse(runtime.exists())
            self.assertTrue(row["owned_runtime_removed"])
            self.assertIn({"name": "owned-runtime-removed", "passed": True}, row["checks"])

    def test_rust_offer_to_c_requires_observed_peer_traffic(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            args = SimpleNamespace(output=root, reference=root / "receipt", expect_origin="pinned",
                                   capture_linux_images=False)
            for role in dht_daemons.ROLES:
                path = root / ("rust-" + role)
                path.touch()
                setattr(args, "rust_" + role, path)
                setattr(args, "rust_" + role + "_build_log", None)
            official = {role: root / ("c-" + role) for role in dht_daemons.ROLES}
            reference = Mock(executables=official, statistics={"service": root / "c-statistics"}, environment={})
            report = {"cases": {DHT_PEERS: {"status": "pending"}}}
            offers, reads = [], []

            @contextmanager
            def isolated(output, row, clients, services, *, port, images):
                cache = {}
                c_service = services.binaries["service"] == official["service"]
                identity = ("1" if c_service else "2") * 52
                url = f"gnunet://hello/{identity}/{'3' * 103}/999"
                if not c_service:
                    url += "?ip+udp=127.0.0.1%3A42000"

                def command(name, argv, **kwargs):
                    if name == "hello":
                        reads.append((services.binaries["service"], argv[0], url))
                        return (url + "\n").encode()
                    if name == "offer-peer-hello":
                        offers.append((services.binaries["service"], argv[0], argv[-1]))
                        return b""  # Local write succeeds. No packet crosses between caches.
                    key = argv[argv.index("-k") + 1]
                    if name == "put":
                        cache[key] = Block(key, argv[argv.index("-d") + 1]).result()
                        return b""
                    self.assertEqual(name, "get")
                    return cache.get(key, b"")

                with Harness(output, {}, report=row) as harness, stub_commands(harness, command):
                    yield NodeSession(Node(harness, clients, output / "dht.conf"),
                                      SimpleNamespace(running=lambda _: nullcontext()), output)

            with (patch.object(dht_daemons, "require_private_network"),
                  patch.object(dht_daemons.ReferenceBuild, "load", return_value=reference),
                  patch.object(dht_daemons, "node_session", isolated),
                  patch.object(dht_daemons, "local_operations")):
                dht_daemons.run(args, report)

            advertised, = [url for service, cli, url in reads
                           if service == args.rust_service and cli == official["hello"]]
            self.assertEqual(offers, [(official["service"], args.rust_hello, advertised)])
            case = report["cases"][DHT_PEERS]
            self.assertEqual(case["status"], "failed")
            self.assertIn("DHT GET did not return the peer's TEST block", case["failure"])
            for node in case["nodes"].values():
                observations = {row["name"] for row in node["checks"] if row["passed"]}
                self.assertLessEqual({"local-test-block", "isolated-cache-miss"}, observations)
                self.assertNotIn("remote-test-block", observations)

    def test_queued_get_cannot_substitute_for_monitored_put(self):
        for deliver_put in (False, True):
            with self.subTest(deliver_put=deliver_put), TemporaryDirectory() as tmp:
                harness = Harness(Path(tmp), {})
                node = Node(harness, Programs({role: Path(role) for role in ("client", "put")}, {}), Path("node.conf"))
                monitor = {"pending": b"", "master": None}
                gets = 0

                def command(name, argv, **kwargs):
                    nonlocal gets
                    if name == "get":
                        gets += 1
                        if gets == 2:
                            monitor["pending"] += b"GET #0: type 8, key `query'\nGET #1: type 8, key `query'\n"
                    elif name == "put" and deliver_put:
                        monitor["pending"] += b"PUT 2 (end of time): type 8, key `block', data `payload'\n"
                    return b""

                with (stub_commands(harness, command),
                      patch("daemon_compare.processes.select.select", return_value=([], [], []))):
                    args = (node, node, monitor, "query", Block("block", "payload"))
                    if deliver_put:
                        self.assertEqual(monitored_put(*args), (3, "03-put.stdout"))
                    else:
                        with self.assertRaises(TimeoutError):
                            monitored_put(*args)
                observed = [row["observation"]["actual_line"] for row in harness.checks
                            if row["passed"] and row["name"] == "observed-put"]
                self.assertEqual(observed, ["PUT 2 (end of time): type 8, key `block', data `payload'"] if deliver_put else [])

    def test_lookup_evidence_references_each_decisive_client_output(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            harness = Harness(directory, {})
            node = Node(harness, Programs({"client": Path("client")}, {}), Path("node.conf"))
            block = Block("query", "payload")
            monitor = {"pending": b"GET #0: type 8, key `query'\r\n"}
            output = iter((b"", block.result(), b"", block.result()))
            with stub_commands(harness, lambda *_args, **_kwargs: next(output)):
                self.assertEqual(block.observe(node, "original-hit", present=True), (2, "02-get.stdout"))
                monitored_miss(node, node, monitor, block.key, miss="restart-miss")
                self.assertEqual(block.observe(node, "restart-hit", present=True), (1, "04-get.stdout"))

            for observation, filename, expected in zip(
                ("original-hit", "restart-miss", "restart-hit"),
                ("02-get.stdout", "03-get.stdout", "04-get.stdout"),
                (block.result(), b"", block.result()),
            ):
                check, = (row for row in harness.checks if row["name"] == observation)
                self.assertEqual(check["observation"], {"key": block.key, "stdout": filename})
                self.assertEqual((directory / filename).read_bytes(), expected)
            monitor_check, = (row for row in harness.checks if row["name"] == "observed-get")
            self.assertEqual(monitor_check["observation"]["actual_line"], monitor_check["observation"]["expected"] + "\r")

    def test_seed_put_cannot_substitute_for_a_result_after_restart(self):
        def response(index):
            return f"RESPONSE #{index} (end of time): type 8, key `block', data `payload'"

        for notification in (response(2), "PUT 2 (end of time): type 8, key `block', data `payload'"):
            with self.subTest(notification=notification):
                harness = Harness(Path("."), {})
                monitor = {"pending": f"GET #1: type 8, key `block'\n{notification}\n".encode("ascii")}
                args = (SimpleNamespace(harness=harness), monitor, "peer-result-monitor-response",
                        response, ("block",), 1)
                if notification == response(2):
                    observe_after_gets(*args)
                else:
                    with self.assertRaises(ValueError):
                        observe_after_gets(*args)
                self.assertEqual(any(row["name"] == "peer-result-monitor-response" for row in harness.checks),
                                 notification == response(2))


if __name__ == "__main__":
    unittest.main()
