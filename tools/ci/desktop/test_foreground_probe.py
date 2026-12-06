#!/usr/bin/env python3
"""Check the desktop foreground probe without running services."""

import io
import os
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from foreground_evidence import MISSING_CATALOG_DIAGNOSTIC, NODE_PROFILES, PUBLICATION_OBSERVATION, node_ready
from foreground_probe import (
    native_resolver_results, observe_node_hello, publication_cycle, resolver_connection, resolver_query, verify_gns_defaults,
    verify_missing_catalog, verify_node_profiles,
)
from resolver_evidence import LOG as RESOLVER, LOOKUPS


WIRE_ID = b"\x00\xff\x80\x01"
END = b"\x00\x08\x00\x05" + WIRE_ID


class Stream:
    def __init__(self, replies):
        self.replies = io.BytesIO(replies)
        self.request = None

    def settimeout(self, seconds):
        if seconds <= 0:
            raise ValueError("expected positive timeout")

    def sendall(self, data):
        self.request = data

    def recv(self, length):
        return self.replies.read(min(length, 3))


class DesktopResolver(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "exercises the Windows CPython/Winsock boundary")
    def test_windows_connects_to_named_dotnet_listener_and_checks_its_pid(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            endpoint = root / "resolver"
            ready = root / "ready"
            script = """
                $ErrorActionPreference = 'Stop'
                $server = [Net.Sockets.Socket]::new('Unix', 'Stream', 'Unspecified')
                try {
                    $server.Bind([Net.Sockets.UnixDomainSocketEndPoint]::new($env:PROBE_SOCKET))
                    $server.Listen(2)
                    [IO.File]::WriteAllText($env:PROBE_READY, '')
                    $wrong = $server.Accept()
                    $wrong.Dispose()
                    $peer = $server.Accept()
                    try {
                        $peer.ReceiveTimeout = 5000
                        $byte = [byte[]]::new(1)
                        if ($peer.Receive($byte) -ne 1 -or $byte[0] -ne 42) { exit 1 }
                        if ($peer.Send($byte) -ne 1) { exit 1 }
                    } finally { $peer.Dispose() }
                } finally { $server.Dispose() }
            """
            with subprocess.Popen(
                ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                env={**os.environ, "PROBE_SOCKET": str(endpoint), "PROBE_READY": str(ready)},
                stdin=subprocess.DEVNULL,
            ) as server:
                try:
                    deadline = time.monotonic() + 10
                    while not ready.exists():
                        self.assertIsNone(server.poll(), "the native listener exited before readiness")
                        self.assertLess(time.monotonic(), deadline, "the native listener did not become ready")
                        time.sleep(0.05)
                    with self.assertRaisesRegex(RuntimeError, "wrong RESOLVER listener process"):
                        with resolver_connection(endpoint, os.getpid()):
                            self.fail("accepted the wrong server PID")
                    with resolver_connection(endpoint, server.pid) as stream:
                        stream.sendall(b"*")
                        self.assertEqual(stream.recv(1), b"*")
                    self.assertEqual(server.wait(timeout=5), 0)
                finally:
                    if server.poll() is None:
                        server.kill()

    def test_address_and_end_with_split_reads(self):
        stream = Stream(b"\x00\x0c\x00\x05" + WIRE_ID + b"\x7f\x00\x00\x01" + END)
        result = resolver_query(stream, WIRE_ID, LOOKUPS[0])
        self.assertEqual(result, {"127.0.0.1"})
        self.assertEqual(stream.request[:8], b"\x00\x1a\x00\x04\x00\x00\x00\x00")
        self.assertEqual(stream.request[12:], WIRE_ID + b"localhost\0")

    def test_reverse_name_and_no_record_are_distinct(self):
        frame = b"\x00\x13\x00\x05" + WIRE_ID + b"Localhost.\0"
        cases = ((LOOKUPS[2], socket.AF_INET, b"\x7f\0\0\x01"),
                 (LOOKUPS[3], socket.AF_INET6, b"\0" * 15 + b"\x01"))
        for lookup, family, payload in cases:
            for replies, expected in ((frame + END, {"localhost"}), (END, set())):
                with self.subTest(query=lookup.query, expected=expected):
                    stream = Stream(replies)
                    self.assertEqual(resolver_query(stream, WIRE_ID, lookup), expected)
                    self.assertEqual(int.from_bytes(stream.request[:2], "big"), 16 + len(payload))
                    self.assertEqual(stream.request[4:8], b"\0\0\0\x01")
                    self.assertEqual(int.from_bytes(stream.request[8:12], "big"), family)
                    self.assertEqual(stream.request[12:], WIRE_ID + payload)

    def test_native_reverse_uses_the_correct_socket_address_on_both_families(self):
        for lookup, endpoint in ((LOOKUPS[2], ("127.0.0.1", 0)), (LOOKUPS[3], ("::1", 0, 0, 0))):
            with self.subTest(query=lookup.query), patch("socket.getnameinfo", return_value=("Localhost.", "0")) as getname:
                self.assertEqual(native_resolver_results(lookup), {"localhost"})
                getname.assert_called_once_with(endpoint, socket.NI_NAMEREQD | socket.NI_NUMERICSERV)

    def test_wrong_id_short_frame_and_absent_end_fail(self):
        frame = b"\x00\x0c\x00\x05" + WIRE_ID + b"\x7f\0\0\x01"
        for replies in (END[:7] + b"\xff", frame[:9], frame):
            with self.subTest(replies=replies), self.assertRaises(RuntimeError):
                resolver_query(Stream(replies), WIRE_ID, LOOKUPS[0])

    def test_numeric_ptr_is_never_positive(self):
        frame = b"\x00\x12\x00\x05" + WIRE_ID + b"127.0.0.1\0"
        with self.assertRaisesRegex(RuntimeError, "numeric RESOLVER PTR"):
            resolver_query(Stream(frame + END), WIRE_ID, LOOKUPS[2])


class DesktopDiscovery(unittest.TestCase):
    def test_rejects_host_libexec_even_when_package_data_was_discovered(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "extracted"
            data = prefix / "share/gnunet"
            data.mkdir(parents=True)
            (prefix / "lib/gnunet/libexec").mkdir(parents=True)
            host = root / "host-libexec"
            host.mkdir()
            with patch("foreground_probe.client", side_effect=[[os.fsencode(data)], [os.fsencode(host)]]):
                with self.assertRaisesRegex(RuntimeError, "LIBEXECDIR outside the extracted archive"):
                    verify_gns_defaults(prefix, io.StringIO())


class DesktopNodeProfiles(unittest.TestCase):
    def test_runs_each_profile_with_independent_state_and_one_resolver_observation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = "[peerstore]\nUSE_INCLUDED_HELLOS = NO\n"
            config_source = root / "base.conf"
            config_source.write_text(base, encoding="ascii")
            actors = ("one", "one", "two", "two", "three", "three", "four", "four")
            with (patch("foreground_probe.PROBE_CONFIG", config_source),
                  patch("foreground_probe.private_directories") as private,
                  patch("foreground_probe.run_node", side_effect=actors) as run,
                  patch("foreground_probe.verify_transport_credentials")):
                verify_node_profiles(root / "package", root, root / "logs")
            cases = (
                ("ipv4-tcp-udp", ("--tcp-bind", "127.0.0.1:0", "--udp4-bind", "127.0.0.1:0"), base),
                ("ipv6-tcp-udp", ("--tcp-bind", "[::1]:0", "--udp6-bind", "[::1]:0"), base),
                ("ipv4-quic-http3", (), base + "\n[communicator-quic]\nBINDTO = 127.0.0.1:0\n"
                 "\n[communicator-http3]\nBINDTO = 127.0.0.1:0\n"),
                ("ipv6-quic-http3", (), base + "\n[communicator-quic]\nBINDTO = [::1]:0\n"
                 "\n[communicator-http3]\nBINDTO = [::1]:0\n"),
            )
            self.assertEqual(len(run.call_args_list), len(cases) * 2)
            self.assertEqual([call.args for call in private.call_args_list],
                             [(root / f"{name}-state", root / f"{name}-ipc") for name, _, _ in cases])
            for index, (name, options, contents) in enumerate(cases):
                config = root / f"{name}.conf"
                self.assertEqual(config.read_text(encoding="ascii"), contents)
                for offset, phase in enumerate(("start", "restart")):
                    call = run.call_args_list[index * 2 + offset]
                    with self.subTest(name=name, phase=phase):
                        self.assertEqual(call.args[1:4], (*private.call_args_list[index].args, config))
                        self.assertEqual(call.args[-2].arguments(), options)
                        self.assertEqual(call.args[-1], phase)
                        resolver = root / "logs" / RESOLVER if index == offset == 0 else None
                        self.assertEqual(call.kwargs["resolver_log"], resolver)

    def test_hello_observer_retries_until_publication_and_preserves_the_matching_output(self):
        node = next(profile for profile in NODE_PROFILES if profile.name == "ipv6-tcp-udp")
        peer_hex = b"0" * 63 + b"1"
        peer_base32 = b"0" * 51 + b"G"
        ready = node_ready(b"READY " + peer_hex + b" tcp=[::1]:6060 udp=[::1]:6061", node)
        partial = (b"gnunet://hello/" + peer_base32 + b"/" + b"0" * 103 + b"/123?tcp=%5B%3A%3A1%5D%3A6060")
        complete = partial + b"&udp=%5B%3A%3A1%5D%3A6061\r\n"
        responses = [subprocess.CompletedProcess([], 0, stdout=raw) for raw in (partial + b"\n", complete)]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / node.artifact("start", "hello")
            process = SimpleNamespace(poll=lambda: None)
            with (patch("foreground_probe.invoke_client", side_effect=responses) as invoke,
                  patch("foreground_probe.time.sleep")):
                observe_node_hello(process, root / "package", root / "ipc", root / "fixture", {}, ready, output)
            self.assertEqual(output.read_bytes(), complete)
            self.assertEqual(len(invoke.call_args_list), 2)
            for invocation in invoke.call_args_list:
                self.assertEqual(invocation.args[:-1], (root / "package", "gnunet-hello", root / "fixture", {},
                                                         ("--export-hello", "--pils-socket", root / "ipc" / "pils")))
                self.assertGreater(invocation.args[-1], 0)


class PackagedPublication(unittest.TestCase):
    def test_restart_requires_new_content_and_rejects_replays_through_retirement(self):
        old = b"gnunet://fs/chk/old"
        fresh = b"gnunet://fs/chk/new"
        for first, last, body, error in (
            (old, b"", b"source", "a new CHK"),
            (fresh, old + b"\n", b"source", "exactly one published URI"),
            (fresh, b"", b"other", "differs from"),
            (fresh, b"", b"source", None),
        ):
            with self.subTest(first=first, last=last, body=body), TemporaryDirectory() as tmp:
                root = Path(tmp)
                source, output, trace = root / "source", root / "download", root / "stdout"
                source.write_bytes(b"source")

                @contextmanager
                def process(*_):
                    trace.write_bytes(first + b"\r\n")
                    yield None, trace
                    with trace.open("ab") as stream:
                        stream.write(last)

                with patch("foreground_probe.staged_process", process), \
                        patch("foreground_probe.client", side_effect=lambda *_: output.write_bytes(body)):
                    def check():
                        return publication_cycle(root, {}, root / "config", root, source,
                                                 output, "restart", io.StringIO(), previous=old)

                    if error:
                        with self.assertRaisesRegex(RuntimeError, error):
                            check()
                    else:
                        self.assertEqual(check(), fresh)

    def test_missing_catalog_refusal_preserves_an_optional_wal(self):
        for wal_present, change in ((False, None), (True, None), (True, "wal"),
                                    (False, "image"), (True, "diagnostic")):
            with self.subTest(wal_present=wal_present, change=change), TemporaryDirectory() as tmp:
                root = Path(tmp)
                image, wal = root / "catalog.image", root / "records.wal"
                image.write_bytes(b"catalog")
                if wal_present:
                    wal.write_bytes(b"original")

                def run(*_args, **_kwargs):
                    self.assertFalse(image.exists())
                    if change == "image":
                        image.write_bytes(b"new")
                    elif change == "wal":
                        wal.write_bytes(b"changed")
                    diagnostic = "unrelated failure" if change == "diagnostic" else MISSING_CATALOG_DIAGNOSTIC
                    message = f"gnunet-auto-share: automatic sharing failed; original: {diagnostic}\n"
                    return subprocess.CompletedProcess([], 1, b"", message.encode("ascii"))

                trace = io.StringIO()
                config, watched = root / "config", root / "source"
                with patch("foreground_probe.invoke_client", side_effect=run) as client:
                    if change:
                        error = "did not report" if change == "diagnostic" else "catalog and its WAL unchanged"
                        with self.assertRaisesRegex(RuntimeError, error):
                            verify_missing_catalog(root, {}, config, watched, root, trace)
                        self.assertNotIn(PUBLICATION_OBSERVATION, trace.getvalue())
                    else:
                        verify_missing_catalog(root, {}, config, watched, root, trace)
                        self.assertFalse(image.exists())
                        self.assertEqual(wal.exists(), wal_present)
                        self.assertIn('"phase": "missing-catalog"', trace.getvalue())
                    client.assert_called_once_with(root, "gnunet-auto-share", config, {},
                                                   ("-D", "-d", str(watched)), 15)


if __name__ == "__main__":
    unittest.main()
