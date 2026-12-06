"""Pure controls for private peer configuration and TCP circuit attribution."""

from configparser import ConfigParser
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from daemon_compare.peer_credentials import prepare_quic_credentials
from daemon_compare.peer_nodes import Node, node_config, start_c
from daemon_compare.peer_tcp_contract import directed_circuit, owned_listener, tcp_rows
from daemon_compare.peer_topology import C_START_ORDER, LOOPBACK, Transport, checked_hello, configuration, endpoint
from daemon_compare.processes import Harness, artifact, private_environment


PEER = b"040G2081040G2081040G2081040G2081040G2081040G2081040G"
BASE = b"gnunet://hello/" + PEER + b"/" + b"0" * 103 + b"/1700000000"


def fixture_address(raw, port):
    return "".join(f"{int.from_bytes(raw[i:i + 4], sys.byteorder):08X}"
                   for i in range(0, len(raw), 4)) + f":{port:04X}"


def fixture_row(state, local, remote, inode):
    return f"  0: {local} {remote} {state} 0:0 0:0 0 1000 0 {inode} 0 arbitrary\n"


class TestTcpPeerControls(unittest.TestCase):
    def test_hello_requires_single_exact_port_family_and_protocol(self):
        self.assertIsNone(checked_hello(BASE + b"\n", "[::1]:1000"))
        self.assertEqual(checked_hello(BASE + b"?tcp=%5B%3A%3A1%5D%3A1000\n", "[::1]:1000"),
                         (PEER, b"01" * 32))
        self.assertEqual(checked_hello(BASE + b"?tcp=127.0.0.1%3A1000\n", "127.0.0.1:1000"),
                         (PEER, b"01" * 32))
        for query in (b"tcp=[::1]:1", b"tcp=127.0.0.1:1000", b"udp=[::1]:1000",
                      b"tcp=[::1]:1000&tcp=[::1]:1000", b"tcp=[::1]:1000\nextra"):
            with self.subTest(query=query), self.assertRaises(ValueError):
                checked_hello(BASE + b"?" + query + b"\n", "[::1]:1000")

    def test_kernel_rows_require_original_owners_and_direction_in_both_families(self):
        for raw, host in ((b"\x7f\0\0\x01", "127.0.0.1"), (b"\0" * 15 + b"\x01", "::1")):
            listener, source = fixture_address(raw, 2000), fixture_address(raw, 40000)
            no_peer = fixture_address(b"\0" * len(raw), 0)
            rows = tuple(tcp_rows("header\n" + fixture_row("0A", listener, no_peer, 101)
                                  + fixture_row("01", source, listener, 102)
                                  + fixture_row("01", listener, source, 103)))
            target = (host, 2000)
            with self.subTest(host=host):
                self.assertEqual(owned_listener(rows, {101, 103}, target), 101)
                self.assertIsNone(owned_listener(rows, {102, 103}, target))
                self.assertEqual(directed_circuit(rows, {102}, {101, 103}, host, target)["accepted_inode"], 103)
                self.assertIsNone(directed_circuit(rows, {101, 103}, {102}, host, target))
                self.assertIsNone(directed_circuit(rows, {102}, {101}, host, target))

    def test_node_config_disables_sources_other_than_direct_case_listener(self):
        class Harness:
            def record_configuration(self, path):
                return path

        with tempfile.TemporaryDirectory() as tmp:
            for family in LOOPBACK:
                for rust in (False, True):
                    root = Path(tmp) / f"{family}-{rust}"
                    root.mkdir()
                    config = root / "node.conf"
                    _, ipc, sockets, _ = node_config(Harness(), root, config, family, 9000, rust=rust)
                    contents = ConfigParser()
                    contents.read_string(config.read_text())
                    address = endpoint(LOOPBACK[family], 9000)
                    self.assertEqual(contents["peerstore"]["USE_INCLUDED_HELLOS"], "NO")
                    self.assertEqual(contents["topology"]["TARGET-CONNECTION-COUNT"], "0")
                    self.assertEqual(contents["communicator-tcp"]["BINDTO"], address)
                    self.assertEqual(contents["communicator-tcp"].get("HOLE_EXTERNAL"), None if rust else address)
                    self.assertNotIn("communicator-udp", contents)
                    self.assertEqual(sockets["core"], ipc / ("core" if rust else "core.sock"))


class TestUdpPeerControls(unittest.TestCase):
    def test_hello_requires_only_the_chosen_udp_endpoint(self):
        for host in LOOPBACK.values():
            address = endpoint(host, 9000)
            query = b"udp=" + address.encode("ascii")
            with self.subTest(host=host):
                self.assertEqual(checked_hello(BASE + b"?" + query + b"\n", address, Transport.UDP),
                                 (PEER, b"01" * 32))
                for bad in (b"tcp=" + address.encode("ascii"), query + b"&udp=127.0.0.1:9100"):
                    with self.assertRaises(ValueError):
                        checked_hello(BASE + b"?" + bad + b"\n", address, Transport.UDP)

    def test_private_loopback_configuration_pins_bind_and_advertised_endpoint(self):
        for family, host in LOOPBACK.items():
            for rust in (False, True):
                aux = 9100 if family == 6 and not rust else None
                with self.subTest(family=family, rust=rust):
                    config, _ = configuration(Path("/tmp/gn-udp"), family, 9000, rust=rust,
                                              transport=Transport.UDP, auxiliary_v4=aux)
                    udp = config["communicator-udp"]
                    address = endpoint(host, 9000)
                    self.assertNotIn("communicator-tcp", config)
                    self.assertEqual(udp["DISABLE_BROADCAST"], "YES")
                    self.assertEqual(udp["DISABLE_V6"], "YES" if family == 4 else "NO")
                    self.assertEqual(udp["BINDTO" if family == 4 else "BINDTO6"], address)
                    self.assertEqual(udp.get("HOLE_EXTERNAL"), None if rust else address)
                    if family == 6:
                        self.assertEqual(udp.get("BINDTO"), None if rust else "127.0.0.1:9100")
        with self.assertRaisesRegex(ValueError, "explicit IPv4 bind"):
            configuration(Path("/tmp/gn-udp"), 6, 9000, rust=False, transport=Transport.UDP)

    def test_reference_udp_exit_status_applies_only_to_its_communicator(self):
        root = Path("/tmp/gn-udp")
        communicator = {"row": {"name": "c-communicator"}}
        core = {"row": {"name": "c-core"}}
        for side, transport, expected in (("c", Transport.UDP, 1), ("c", Transport.TCP, 0),
                                           ("rust", Transport.UDP, 0)):
            with self.subTest(side=side, transport=transport):
                node = Node(side, transport, 4, root, root / "node.conf", {}, root / "gnunet-hello",
                            communicator, ((communicator, None), (core, None)), 9000)
                self.assertEqual(node.stop_status(communicator), expected)
                self.assertEqual(node.stop_status(core), 0)


class TestRawQuicPeerControls(unittest.TestCase):
    def test_config_hello_and_ready_allow_only_the_selected_raw_endpoint(self):
        root = Path("/tmp/gn-quic")
        transport = Transport.QUIC
        self.assertEqual(transport.rust_bind_args(4), ())
        for family, host in LOOPBACK.items():
            address = endpoint(host, 9000)
            with self.subTest(family=family):
                for rust in (False, True):
                    config, _ = configuration(root, family, 9000, rust=rust, transport=transport)
                    self.assertEqual([key for key in config if key.startswith("communicator-")],
                                     ["communicator-quic"])
                    quic = config["communicator-quic"]
                    self.assertEqual(quic["BINDTO"], address)
                    self.assertEqual(quic.get("HOLE_EXTERNAL"), None if rust else address)
                    self.assertEqual(quic.get("KEY_FILE"), root / "cert.key" if rust else None)
                    self.assertEqual(quic.get("CERT_FILE"), root / "cert.crt" if rust else None)
                encoded = address.encode("ascii")
                self.assertEqual(checked_hello(BASE + b"?quic=" + encoded + b"\n", address, transport),
                                 (PEER, b"01" * 32))
                with self.assertRaisesRegex(ValueError, "loopback QUIC"):
                    checked_hello(BASE + b"?http3=" + encoded + b"\n", address, transport)
                prefix = b"READY " + b"01" * 32 + b" tcp=none udp=none quic="
                self.assertEqual(transport.ready_pattern.fullmatch(prefix + encoded + b"\n")[2], encoded)
                self.assertIsNone(transport.ready_pattern.fullmatch(prefix + encoded + b" http3=" + encoded + b"\n"))

    def test_start_requires_credentials_and_only_c_communicator_runs_from_their_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = Mock()
            with self.assertRaisesRegex(ValueError, "prepared TLS credentials"):
                node_config(harness, root, root / "peer.conf", 4, 0, rust=True, transport=Transport.QUIC)
            self.assertFalse((root / "state").exists())
            for file in ("cert.crt", "cert.key"):
                (root / file).touch()
            output = root / "out"
            output.mkdir()
            program = {role: root / role for role in (*C_START_ORDER, "hello")}
            with patch("daemon_compare.peer_nodes.reserve_port", return_value=9000):
                start_c(harness, root, output, 4, Mock(environment={}), program, {}, transport=Transport.QUIC)
            self.assertEqual({call.args[0]: call.kwargs["cwd"] for call in harness.start.call_args_list
                              if "cwd" in call.kwargs}, {"c-communicator": root})

    @unittest.skipUnless(shutil.which("openssl", path=os.defpath), "requires system OpenSSL")
    def test_fixture_preserves_only_its_public_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "node"
            output = root.with_name("out")
            root.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            with Harness(output, {}) as harness:
                row = prepare_quic_credentials(harness, root, output, "sender", private_environment(root))
            key = root / "cert.key"
            public = output / "sender-quic.crt"
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertIn(b"BEGIN PRIVATE KEY", key.read_bytes())
            self.assertIn(b"BEGIN CERTIFICATE", public.read_bytes())
            self.assertEqual(public.read_bytes(), (root / "cert.crt").read_bytes())
            self.assertEqual(row["public_certificate"], artifact(public, output))
            self.assertFalse(any(b"BEGIN PRIVATE KEY" in entry.read_bytes() for entry in output.iterdir()))


if __name__ == "__main__":
    unittest.main()
