"""Exercise the Resolver observation boundaries without launching reference actors."""

from contextlib import contextmanager, nullcontext
from functools import partial
from hashlib import sha256
from pathlib import Path
import signal
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from daemon_compare import dns_fixture, linux_socket
from daemon_compare.unix_credentials import LINUX_UCRED
import resolver_daemons
from resolver_daemons import ConnectionCapture
import resolver_ptr


ENDPOINT = Path("/tmp/private-resolver.sock")
CLIENT_PID = 14
SERVICE_PID = 15
CLIENT = SimpleNamespace(pid=CLIENT_PID, poll=lambda: None)
SOCKET = {"fd": 4, "inode": 522, "path": str(ENDPOINT), "peer": {"pid": SERVICE_PID, "uid": 1000, "gid": 1000}}
IMAGES = {"binary": {"sha256": "bound-client"}}


class ResolverExchanges(unittest.TestCase):
    def test_runs_selected_profiles_and_retains_pinned_fixtures_for_capture(self):
        for capture_forward, capture_reverse, private_dns, changed, profiles in (
            (True, False, False, "hosts", []), (True, False, False, "resolv.conf", []),
            (False, True, True, "resolv.conf", []),
            (True, False, False, None, ["forward-hosts"]),
            (True, False, True, None, ["forward-hosts"]),
            (False, True, True, None, ["reverse-ptr"]),
            (True, True, True, None, ["forward-hosts", "reverse-ptr"]),
            (False, False, False, None, ["forward-hosts"]),
            (False, False, True, None, ["forward-hosts", "reverse-ptr"]),
        ):
            with (self.subTest(forward=capture_forward, reverse=capture_reverse, private_dns=private_dns, changed=changed),
                  tempfile.TemporaryDirectory() as temporary):
                root = Path(temporary)
                inputs = {name: (resolver_daemons.FIXTURES / ("resolver." + name)).read_bytes()
                          for name in ("hosts", "resolv.conf")}
                for name, expected in inputs.items():
                    extra = b"# private system entry\n" if changed == name else b""
                    (root / name).write_bytes(expected + extra)
                service = root / "rust-service"
                args = SimpleNamespace(output=root, capture_forward_connections=capture_forward,
                                       capture_reverse_connections=capture_reverse, private_dns=private_dns,
                                       rust_service=service, rust_client=None)
                report = {"participants": {name: {"path": str(program), "sha256": "bound"}
                                           for name, program in (("rust_service", service), ("c_client", root / "c-client"))},
                          "directions": {"C-to-Rust": {"status": "pending"}}}
                actors = Mock()
                actors.pair.return_value = SimpleNamespace(service=service, client=root / "c-client")
                namespace = {"parent_netns": 1, "netns": 2}
                with (patch.object(resolver_daemons, "HOSTS", root / "hosts"),
                      patch.object(dns_fixture, "RESOLV", root / "resolv.conf"),
                      patch.object(dns_fixture, "require_private_network", return_value=namespace),
                      patch.object(resolver_daemons, "socket_duplication", return_value=Mock()),
                      patch.object(resolver_daemons, "require_private_network", return_value=namespace),
                      patch.object(resolver_daemons, "case") as run_case,
                      patch.object(resolver_daemons, "client_service_comparison", return_value=nullcontext(actors)) as comparison):
                    if changed:
                        with self.assertRaisesRegex(ValueError, f"pinned {changed} fixture"):
                            resolver_daemons.run(args, report)
                        self.assertFalse((root / "hosts-fixture").exists())
                        self.assertFalse((root / "resolv-fixture").exists())
                        comparison.assert_not_called()
                    else:
                        resolver_daemons.run(args, report)
                        actors.pair.assert_called_once_with("C-to-Rust")
                        self.assertEqual(report["directions"]["C-to-Rust"]["status"], "passed")
                        actual = [call.args[0].name for call in run_case.call_args_list]
                        self.assertEqual(actual, profiles)
                        captured = [call.args[0].name for call in run_case.call_args_list if call.kwargs["capture"]]
                        if capture_forward or capture_reverse:
                            self.assertEqual(captured, profiles)
                            self.assertEqual(report["captured_profiles"], profiles)
                            self.assertEqual((root / "hosts-fixture").read_bytes(), inputs["hosts"])
                            self.assertEqual(report["private_network"], {"before": namespace, "after": namespace})
                        else:
                            self.assertEqual(captured, [])
                            self.assertNotIn("captured_profiles", report)
                            self.assertFalse((root / "hosts-fixture").exists())
                        if capture_reverse:
                            expected_digest = sha256(inputs["resolv.conf"]).hexdigest()
                            self.assertEqual((root / "resolv-fixture").read_bytes(), inputs["resolv.conf"])
                            self.assertEqual(report["resolv"], {"path": str(root / "resolv.conf"), "sha256": expected_digest,
                                                               "artifact": {"path": "resolv-fixture", "sha256": expected_digest}})
                        else:
                            self.assertNotIn("resolv", report)
                        if "reverse-ptr" in profiles:
                            self.assertEqual(report["private_dns"], {**namespace, "nameserver": "127.0.0.1"})
                        else:
                            self.assertNotIn("private_dns", report)

    def test_reverse_capture_requires_private_dns_before_acquiring_resources(self):
        args = SimpleNamespace(rust_service=Path("service"), rust_client=None, private_dns=False,
                               capture_forward_connections=False, capture_reverse_connections=True)
        report = {"directions": {"C-to-Rust": {"status": "pending"}}}
        with patch.object(resolver_daemons, "socket_duplication") as duplicate:
            with self.assertRaisesRegex(ValueError, "--capture-reverse-connections requires --private-dns"):
                resolver_daemons.run(args, report)
            duplicate.assert_not_called()

    def test_direction_requires_its_actual_rust_role_before_opening_inputs(self):
        args = SimpleNamespace(rust_service=Path("wrong-role"), rust_client=None)
        report = {"directions": {"Rust-to-C": {"status": "pending"}}}
        with self.assertRaisesRegex(ValueError, "--rust-service requires selecting"):
            resolver_daemons.run(args, report)

    def test_exact_endpoint_requires_the_owned_service_credentials(self):
        for pid, uid in ((SERVICE_PID, 1000), (SERVICE_PID + 1, 1000), (SERVICE_PID, 0)):
            stream = Mock(family=linux_socket.socket.AF_UNIX, type=linux_socket.socket.SOCK_STREAM)
            stream.getpeername.return_value = str(ENDPOINT)
            stream.getsockopt.return_value = LINUX_UCRED.pack(pid, uid, 1000)
            with (self.subTest(pid=pid, uid=uid),
                  patch.object(linux_socket.socket, "SO_PEERCRED", 17, create=True),
                  patch.object(linux_socket.socket, "socket", return_value=nullcontext(stream)),
                  patch.object(linux_socket.os, "fstat", return_value=SimpleNamespace(st_ino=SOCKET["inode"])),
                  patch.object(linux_socket.os, "geteuid", return_value=1000)):
                def inspect():
                    return linux_socket.inspect(41, 4, SOCKET["inode"], ENDPOINT, SERVICE_PID, lambda *_: 42)

                if (pid, uid) == (SERVICE_PID, 1000):
                    self.assertEqual(inspect(), SOCKET)
                else:
                    with self.assertRaisesRegex(ValueError, "not connected to the owned listener"):
                        inspect()

    def test_dropped_or_replaced_original_connection_cannot_pass(self):
        replaced = SOCKET | {"inode": SOCKET["inode"] + 1}
        for middle, final in ((SOCKET, SOCKET), (None, None), (replaced, replaced), (SOCKET, replaced)):
            with (self.subTest(middle=middle, final=final),
                  patch.object(linux_socket, "owned_pidfd", return_value=nullcontext(41)),
                  patch.object(linux_socket, "socket_fds", return_value=[(4, SOCKET["inode"])]),
                  patch.object(linux_socket, "inspect", side_effect=[SOCKET, middle, final]) as inspect,
                  patch.object(linux_socket.os, "open", return_value=42),
                  patch.object(linux_socket.os, "close") as close):
                capture = Mock(return_value=IMAGES)
                duplicate = Mock()

                def observe():
                    return linux_socket.observe_connection(CLIENT, time.monotonic() + 2, ENDPOINT,
                                                           SERVICE_PID, duplicate, capture)

                if middle == final == SOCKET:
                    self.assertEqual(observe(), {"client_pid": CLIENT_PID, "socket": SOCKET,
                                                 "images_before": IMAGES, "images_after": IMAGES})
                else:
                    with self.assertRaisesRegex(ValueError, "connection changed"):
                        observe()
                captures = 2 if middle == SOCKET else 1
                self.assertEqual((capture.call_count, inspect.call_count), (captures, 1 + captures))
                close.assert_called_once_with(42)

    def test_observation_denial_is_not_retried(self):
        denied = PermissionError("pidfd_getfd denied")
        with (patch.object(linux_socket, "owned_pidfd", return_value=nullcontext(41)),
              patch.object(linux_socket, "socket_fds", return_value=[(4, SOCKET["inode"])]),
              patch.object(linux_socket, "inspect", side_effect=denied) as inspect,
              patch.object(linux_socket.os, "open", return_value=42),
              patch.object(linux_socket.os, "close") as close):
            capture = Mock()
            with self.assertRaises(PermissionError) as raised:
                linux_socket.observe_connection(CLIENT, time.monotonic() + 2, ENDPOINT, SERVICE_PID, Mock(), capture)
            self.assertIs(raised.exception, denied)
            capture.assert_not_called()
            inspect.assert_called_once()
            close.assert_called_once_with(42)

    def test_stop_is_reversed_on_the_same_pidfd_after_interruption(self):
        listener = SimpleNamespace(pid=SERVICE_PID, poll=lambda: None)
        status = SimpleNamespace(si_pid=SERVICE_PID, si_code=linux_socket.os.CLD_STOPPED, si_status=signal.SIGSTOP)
        for failure in (None, InterruptedError("cancelled"), KeyboardInterrupt()):
            with (self.subTest(failure=failure),
                  patch.object(linux_socket, "owned_pidfd", return_value=nullcontext(41)),
                  patch.object(linux_socket.os, "P_PIDFD", 3, create=True),
                  patch.object(linux_socket.os, "waitid", return_value=status, create=True),
                  patch.object(linux_socket.signal, "pidfd_send_signal", create=True) as send):
                def drive():
                    with linux_socket.hold_listener(listener) as resume:
                        if failure is not None:
                            raise failure
                        resume()

                if failure is None:
                    drive()
                else:
                    with self.assertRaises(type(failure)):
                        drive()
                self.assertEqual([call.args for call in send.call_args_list], [(41, signal.SIGSTOP), (41, signal.SIGCONT)])

    def test_resolver_releases_listener_before_waiting_for_real_client_exit(self):
        daemon, result = {"process": SimpleNamespace(pid=SERVICE_PID)}, {}
        active = False

        @contextmanager
        def hold(process):
            nonlocal active
            self.assertIs(process, daemon["process"])
            active = True

            def resume():
                nonlocal active
                active = False

            try:
                yield resume
            finally:
                self.assertFalse(active)

        def command(name, argv, *, while_running):
            self.assertTrue(active)
            while_running(CLIENT, time.monotonic() + 2)
            self.assertFalse(active)
            return "owned-client-logs"

        harness = SimpleNamespace(command_logs=command, images=Mock())
        capture = ConnectionCapture(Mock(), "bound-client", "bound-service")
        exchange = {"client_pid": CLIENT_PID, "socket": SOCKET, "images_before": IMAGES, "images_after": IMAGES}
        with (patch("resolver_daemons.hold_listener", hold),
              patch("resolver_daemons.observe_connection", return_value=exchange) as observe):
            self.assertEqual(capture.command(harness, daemon, ENDPOINT, "lookup-ipv4", ["staged-client"], result),
                             "owned-client-logs")
        self.assertEqual(result, {"original_connection": exchange})
        self.assertEqual(observe.call_args.args[2:4], (ENDPOINT, SERVICE_PID))

    def test_reverse_dns_runs_after_the_original_connection_is_observed(self):
        daemon = {"process": SimpleNamespace(pid=SERVICE_PID)}
        exchange = {"client_pid": CLIENT_PID, "socket": SOCKET, "images_before": IMAGES, "images_after": IMAGES}
        targets = {4: "ptr4-" + "a" * 24 + ".resolver.test", 6: "ptr6-" + "b" * 24 + ".resolver.test"}
        events = []

        @contextmanager
        def hold(_process):
            events.append("hold")
            yield lambda: events.append("resume")

        def observe(*_args):
            self.assertEqual(events[-1], "hold")
            events.append("observe")
            return exchange

        def receive(_max_size):
            self.assertEqual(events[-2:], ["observe", "resume"])
            events.append("query")
            packet = bytes.fromhex("1234 0100 0001 0000 0000 0000") + dns_fixture.dns_name(address.reverse_pointer)
            return packet + bytes.fromhex("000c 0001"), ("127.0.0.1", 33443)

        def command(name, argv, *, while_running):
            nonlocal address
            self.assertEqual(argv[:-2], ["staged-client", "-c", "config"])
            family = int(name.removeprefix("reverse-ipv"))
            address = resolver_ptr.ADDRESSES[0 if family == 4 else 1]
            self.assertEqual(argv[-2:], ["-r", str(address)])
            client = SimpleNamespace(pid=CLIENT_PID, poll=Mock(side_effect=(None, 0)))
            while_running(client, time.monotonic() + 2)
            stdout = Path(temporary) / (name + ".stdout")
            stdout.write_text(targets[family] + "\n", encoding="ascii")
            return SimpleNamespace(stdout=stdout)

        address = None
        sock = Mock()
        sock.recvfrom.side_effect = receive
        sock.sendto.side_effect = lambda data, _peer: len(data)
        harness = SimpleNamespace(command_logs=command, images=Mock(),
                                  check=lambda check, passed, *_: self.assertTrue(passed, check))
        capture = ConnectionCapture(Mock(), "bound-client", "bound-service")
        report = {}
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(resolver_daemons, "hold_listener", hold),
              patch.object(resolver_daemons, "observe_connection", observe),
              patch.object(resolver_ptr.secrets, "token_hex", side_effect=("a" * 24, "b" * 24))):
            run_command = partial(capture.command, harness, daemon, ENDPOINT)
            counts = resolver_ptr.exchange_queries(harness, report, ["staged-client", "-c", "config"], run_command, sock)
        self.assertEqual(counts, (2, 2))
        self.assertEqual(events, ["hold", "observe", "resume", "query"] * 2)
        for family, query in zip((4, 6), report["queries"], strict=True):
            self.assertEqual(query["command"], f"reverse-ipv{family}")
            self.assertEqual(query["expected_name"], targets[family])
            self.assertEqual(query["original_connection"], exchange)
            record, = query["exchanges"]
            self.assertTrue(bytes.fromhex(record["reply_hex"]).endswith(dns_fixture.dns_name(targets[family])))


if __name__ == "__main__":
    unittest.main()
