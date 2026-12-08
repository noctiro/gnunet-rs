#!/usr/bin/env python3
"""Isolated harness-boundary tests; not reference daemon interoperability."""
import contextlib
import copy
from dataclasses import replace
import io
from ipaddress import ip_address
import json
import os
from pathlib import Path
import select
import signal
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import bootstrap_dependencies
from arm_daemons import ArmHarness, wait_for_manager_exit
from build_reference import GIT_BUILD, PUBLISHED_BUILD, recorded_source_state
import published_source
from reference.policy import published_target
import nat_test
from daemon_compare.cases import execute
from daemon_compare.nat_test_contract import KNOWN_EXIT_BLOCKER_SOURCES
from resolver_daemons import address_matches, host_queries
import resolver_ptr
from daemon_compare import dns_fixture, network
from daemon_compare.processes import Harness, artifact
import statistics_daemons
import statistics_storage_probe
from statistics_daemons import StatisticsHarness, read_dump


def frame(value=7, flags=2, names=b"s\0n\0"):
    return (16 + len(names)).to_bytes(2, "big") + b"\0\xa8" + flags.to_bytes(4, "big") + value.to_bytes(8, "big") + names


class ResolverComparisonBoundaries(unittest.TestCase):
    def test_real_alias_selection_excludes_local_shortcuts_and_respects_last_entry(self):
        data = (b"127.0.0.1 localhost\t127.0.0.2\n::1 IP6-LOCALNET\n"
                b"127.0.0.2 runner\n::1 runner v6\n127.0.0.3 runner # last record\n"
                b"::1 earliest\0\n127.0.0.4 earlier\n")
        self.assertEqual(host_queries(data), (("runner", ip_address("127.0.0.3")), ("v6", ip_address("::1"))))
        with self.assertRaisesRegex(ValueError, "non-fast-path IPv4 and IPv6"):
            host_queries(b"127.0.0.1 LOCALHOST\n127.0.0.1 127.0.0.2\n::1 only-v6\n127.0.0.5 incomplete")

    def test_cli_answer_is_one_complete_address(self):
        expected = ip_address("::1")
        self.assertTrue(address_matches(b"0:0:0:0:0:0:0:1\n", expected))
        for wrong in (b"", b"::1", b"::1\n::1\n", b"::2\n", b"::1\n\n"):
            self.assertFalse(address_matches(wrong, expected))


class ResolverPtrBoundaries(unittest.TestCase):
    QUERY_HEADER = bytes.fromhex("b374 0100 0001 0000 0000 0000")
    ANSWER_HEADER = bytes.fromhex("b374 8180 0001 0001 0000 0000")
    V4_NAME = b"\x019\x012\x010\x03192\x07in-addr\x04arpa\0"
    IN_PTR = bytes.fromhex("000c 0001")

    def test_fixture_answers_independent_ipv4_and_ipv6_wire_questions(self):
        # 2001:0db8:0000:0000:0000:0000:0000:0009 in reverse nibble order.
        v6 = (b"\x019" + b"\x010" * 23 + b"\x018\x01b\x01d\x010\x011\x010\x010\x012"
              b"\x03IP6\x04ARPA\0")
        # The owner points at the original QNAME; TTL 60; RDATA is the name ptr.test.
        record = bytes.fromhex("c00c 000c 0001 0000003c 000a") + b"\x03ptr\x04test\0"
        peer = ("127.0.0.1", 54832)
        for address, qname in [("192.0.2.9", self.V4_NAME), ("2001:db8::9", v6)]:
            with self.subTest(address=address):
                question = qname + self.IN_PTR
                query = self.QUERY_HEADER + question
                expected = self.ANSWER_HEADER + question + record
                sock, process, exchanges = Mock(), Mock(), []
                sock.recvfrom.return_value = query, peer
                sock.sendto.return_value = len(expected)
                process.poll.side_effect = (None, 0)
                resolver_ptr.serve(sock, ip_address(address), "ptr.test", exchanges, process, float("inf"))
                sock.sendto.assert_called_once_with(expected, peer)
                self.assertEqual(exchanges, [{"peer": list(peer), "query_hex": query.hex(), "reply_hex": expected.hex()}])

    def test_rejects_wrong_question_or_non_query(self):
        h = self.QUERY_HEADER
        q = self.V4_NAME + self.IN_PTR
        for label, packet in [
            ("address", h + q.replace(b"\x019", b"\x018", 1)), ("type", h + self.V4_NAME + bytes.fromhex("0001 0001")),
            ("class", h + self.V4_NAME + bytes.fromhex("000c 0003")), ("truncated", h + q[:-1]),
            ("trailing-data", h + q + b"\0"), ("response", self.ANSWER_HEADER + q),
            ("multiple-questions", h[:4] + b"\0\2" + h[6:] + q),
        ]:
            with self.subTest(label=label), self.assertRaises(ValueError):
                dns_fixture.answer_one(packet, q, b"\x03ptr\x04test\0")

    def test_refuses_host_network_or_resolver_before_opening_dns_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            namespace, resolv = Path(temporary) / "netns", Path(temporary) / "resolv.conf"
            namespace.touch()
            current = namespace.stat().st_ino
            parent = str(current + 1)
            private = b"nameserver 127.0.0.1\n"
            loopback = [(1, "lo")]
            with patch.object(network, "NETNS", namespace), patch.object(dns_fixture, "RESOLV", resolv):
                for label, uid, prior, interfaces, config in [
                    ("root", 0, parent, loopback, private), ("no parent namespace", 1000, None, loopback, private),
                    ("same namespace", 1000, str(current), loopback, private),
                    ("external interface", 1000, parent, [*loopback, (2, "eth0")], private),
                    ("external server", 1000, parent, loopback, private + b"nameserver 192.0.2.53\n"),
                    ("private", 1000, parent, loopback, private),
                ]:
                    env = {"GNUNET_REFERENCE_PARENT_NETNS": prior} if prior is not None else {}
                    resolv.write_bytes(config)
                    with (self.subTest(label=label), patch.dict(os.environ, env, clear=True),
                          patch.object(os, "geteuid", return_value=uid),
                          patch.object(resolver_ptr.socket, "if_nameindex", return_value=interfaces),
                          patch.object(resolver_ptr.socket, "socket") as open_socket):
                        if label == "private":
                            self.assertEqual(dns_fixture.require_private_dns(),
                                             {"netns": current, "parent_netns": int(parent), "nameserver": "127.0.0.1"})
                        else:
                            with self.assertRaises(ValueError):
                                resolver_ptr.check_queries(None, {}, [], None)
                        open_socket.assert_not_called()


class NatChallengeBoundaries(unittest.TestCase):
    def test_refuses_host_network_before_loading_actors_or_opening_a_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            netns = Path(temporary) / "net"
            netns.touch()
            with (patch.object(network, "NETNS", netns), patch.dict(os.environ, {}, clear=True),
                  patch.object(nat_test, "client_service_comparison") as actors,
                  patch.object(nat_test.socket, "socket") as open_socket):
                with self.assertRaisesRegex(ValueError, "private loopback namespace"):
                    nat_test.run(None, {})
                actors.assert_not_called()
                open_socket.assert_not_called()

    def test_callback_and_natural_exit_are_independent_observations(self):
        success = nat_test.SUCCESS_LINE
        for label, program, callback, exit_result in (
            ("normal", f"print({success!r})", True, 0),
            ("nonzero", f"print({success!r}); raise SystemExit(7)", True, 7),
            ("stuck", f"import time; print({success!r}); time.sleep(30)", True, "timeout"),
            ("duplicate", f"print({success!r}); print({success!r})", True, 0),
            ("duplicate-stuck", f"import time; print({success!r}); print({success!r}); time.sleep(30)", True, "timeout"),
            ("missing", "pass", False, None),
            ("wrong", "print('NAT test result: No challenge')", False, None),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as folder:
                report = {}
                with Harness(Path(folder), dict(os.environ), report=report) as harness:
                    argv = [sys.executable, "-c", program]
                    exit_timeout = 0.1 if exit_result == "timeout" else 2
                    if label in {"normal", "stuck"}:
                        self.assertEqual(nat_test.c_client_challenge(harness, report, argv, exit_timeout=exit_timeout),
                                         exit_result == "timeout")
                    else:
                        with self.assertRaises(ValueError):
                            nat_test.c_client_challenge(harness, report, argv, challenge_timeout=2, exit_timeout=exit_timeout)
                self.assertEqual(report["client_outcome"], {"challenge_callback": callback, "natural_exit": exit_result})
                if exit_result is not None:
                    self.assertIs(report["commands"][0]["timed_out"], exit_result == "timeout")
                if exit_result == "timeout":
                    self.assertEqual(report["commands"][0]["exit_code"], -signal.SIGTERM)

    def test_only_completed_cases_with_the_affected_source_can_be_blocked(self):
        for label, kind, known, fail_case, drift, status in (
            ("pinned", GIT_BUILD, True, False, False, "blocked"),
            ("published", PUBLISHED_BUILD, True, False, False, "blocked"),
            ("another source", GIT_BUILD, False, False, False, "failed"),
            ("other case failed", GIT_BUILD, True, True, False, "failed"),
            ("input drift", GIT_BUILD, True, False, True, "failed"),
        ):
            field, digest = KNOWN_EXIT_BLOCKER_SOURCES[kind]
            reference = SimpleNamespace(receipt={"kind": kind}, upstream={field: digest if known else "another digest"})
            actors = SimpleNamespace(reference=reference, pair=lambda direction: direction)

            @contextlib.contextmanager
            def inputs(*_args, **_kwargs):
                yield actors
                if drift:
                    raise ValueError("reference receipt changed")

            def case(_path, _report, direction, _registration, protocol, _images):
                if fail_case and direction == "Rust-to-C" and protocol == "udp":
                    raise ValueError("challenge not observed")
                return direction == "C-to-Rust"

            with (self.subTest(label=label), tempfile.TemporaryDirectory() as directory,
                  patch.object(nat_test, "require_private_network", return_value={"netns": 2, "parent_netns": 1}),
                  patch.object(nat_test, "client_service_comparison", inputs), patch.object(nat_test, "case", case)):
                root = Path(directory)
                args = SimpleNamespace(output=root / "out", rust_nat=root, capture_linux_images=False,
                                       **{role + "_build_log": None for role in nat_test.RUST_TARGETS})
                result = execute(args, "official-c-nat-test-direct", nat_test.run, "cases", nat_test.NAT_CASES)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["network"], {"netns": 2, "parent_netns": 1})
                if status == "blocked":
                    self.assertEqual(result["blockers"], [nat_test.NAT_EXIT_BLOCKER])
                    self.assertEqual(result["cases"]["C-to-Rust-tcp"]["status"], "blocked")
                    self.assertEqual(result["cases"]["Rust-to-C-tcp"]["status"], "passed")
                else:
                    self.assertNotIn("blockers", result)


class PublishedSourceBoundaries(unittest.TestCase):
    @unittest.skipUnless(hasattr(tarfile, "data_filter"), "safe tar extraction is unavailable")
    def test_source_identity_binds_archive_signature_and_complete_extraction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            release = published_target()
            archive = root / (release.directory + ".tar.gz")
            signature = root / (archive.name + ".sig")
            key = root / "release-key.asc"
            signature.write_bytes(b"signature fixture")
            key.write_bytes(b"public key fixture")
            with tarfile.open(archive, "w:gz") as tar:
                for directory in (release.directory, release.directory + "/.config"):
                    node = tarfile.TarInfo(directory)
                    node.type = tarfile.DIRTYPE
                    tar.addfile(node)
                data = b"official bytes"
                node = tarfile.TarInfo(release.directory + "/meson.options")
                node.mode, node.size = 0o755, len(data)
                tar.addfile(node, io.BytesIO(data))
                node = tarfile.TarInfo(release.directory + "/.config/options")
                node.type, node.linkname = tarfile.SYMTYPE, "../meson.options"
                tar.addfile(node)
            release = replace(release, archive_sha256=published_source.file_hash(archive),
                              signature_sha256=published_source.file_hash(signature))
            output = root / "build"
            output.mkdir()

            def signature_fixture(_release, _archive, _signature, _key, log):
                log.write_bytes(b"signature status fixture")

            with patch.object(published_source, "published_target", return_value=release), \
                    patch.object(published_source, "verify_signature", side_effect=signature_fixture):
                source, inputs = published_source.stage(root, output)
                receipt = {"kind": PUBLISHED_BUILD, "source": str(source), "published_inputs": inputs}
                state = recorded_source_state(receipt)
                self.assertEqual(state["archive_sha256"], release.archive_sha256)
                self.assertNotIn("revision", state)

                def unchanged():
                    with patch.object(published_source, "archive_tree", side_effect=AssertionError("archive reread")):
                        return published_source.source_unchanged(source, inputs, state)

                self.assertTrue(unchanged())
                with self.assertRaisesRegex(ValueError, "unknown official C build source"):
                    recorded_source_state(dict(receipt, kind=GIT_BUILD))
                changed = source / ".git"
                changed.mkdir()
                self.assertFalse(unchanged())
                with self.assertRaisesRegex(ValueError, "extracted release tree differs"):
                    recorded_source_state(receipt)
                changed.rmdir()
                options = source / "meson.options"
                options.write_bytes(b"changed options")
                self.assertFalse(unchanged())
                options.write_bytes(data)
                options.chmod(0o644)
                self.assertFalse(unchanged())
                with self.assertRaisesRegex(ValueError, "extracted release tree differs"):
                    recorded_source_state(receipt)
                options.chmod(0o755)
                self.assertTrue(unchanged())
                self.assertEqual(recorded_source_state(receipt), state)
                for name, info in inputs.items():
                    with self.subTest(input=name):
                        path = Path(info["path"])
                        original = path.read_bytes()
                        path.write_bytes(b"replacement")
                        with self.assertRaisesRegex(ValueError, "published release input changed: " + name):
                            unchanged()
                        path.write_bytes(original)
                self.assertTrue(unchanged())
                Path(inputs["archive"]["path"]).write_bytes(b"replacement")
                with self.assertRaisesRegex(ValueError, "published release input changed: archive"):
                    recorded_source_state(receipt)
                inputs["archive"] = published_source.file_ref(Path(inputs["archive"]["path"]))
                with self.assertRaisesRegex(ValueError, "does not match policy: archive"):
                    recorded_source_state(receipt)

    def test_verifier_rejects_an_unrelated_signing_key(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            unexpected = b"F" * 40
            status = b"[GNUPG:] VALIDSIG " + unexpected + b" 2026-08-20 1787226216 0 4 0 1 10 00 " + unexpected
            result = SimpleNamespace(returncode=0, stdout=status, stderr=b"")
            with patch.object(published_source.subprocess, "run", side_effect=[None, result]):
                with self.assertRaisesRegex(ValueError, "policy's signing key"):
                    published_source.verify_signature(published_target(), root / "archive", root / "signature",
                                                      root / "key", root / "signature.log")


class HarnessBoundaries(unittest.TestCase):
    def test_dump_is_official_complete_canonical_and_nonempty(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dump"
            path.write_bytes(frame(1) + frame(2))
            self.assertEqual([row["value"] for row in read_dump(path)], [1, 2])
            for raw in (b"", frame()[:-1], b"\0\x03\0\xa8", b"private header", frame(flags=3), frame(names=b"s\0n\0extra"), frame() + b"\0"):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    read_dump(path)

    def test_statistics_storage_reports_behavior_and_image_capture_separately(self):
        def check_storage(harness, _actors, _runtime, report, _direction):
            report["persistent_dumps"] = []
            harness.check("storage-exchange", True)

        for capture, coverage in ((False, "not-requested"), (True, "incomplete")):
            with self.subTest(capture=capture), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                actor = root / "service"
                actor.write_bytes(b"storage actor fixture")
                reference = Mock(raw=b"{}", receipt={"kind": GIT_BUILD, "upstream": {}},
                                 executables={"service": actor}, environment={})
                reference.receipt_identity.return_value = {}
                reference.source_unchanged.return_value = True
                reference.receipt_unchanged.return_value = True
                reference.artifacts_unchanged.return_value = True
                args = SimpleNamespace(output=root / "result", reference=root / "reference.json",
                                       expect_origin="pinned", rust_service=actor, normal_only=False,
                                       watch_initial=None, storage_interchange="C-to-Rust",
                                       capture_linux_images=capture)
                with (patch.object(statistics_daemons.ReferenceBuild, "load", return_value=reference),
                      patch.object(statistics_daemons, "fingerprints", return_value={}),
                      patch.object(statistics_daemons, "Images", return_value=object()),
                      patch.object(statistics_storage_probe, "run", side_effect=check_storage),
                      contextlib.redirect_stdout(io.StringIO())):
                    status = statistics_daemons.run_suite(args)
                report = json.loads((args.output / "result.json").read_bytes())
                self.assertEqual(report["linux_image_capture"]["status"], coverage)
                self.assertIn({"name": "storage-exchange", "passed": True}, report["checks"])
                self.assertEqual(report["cleanup_errors"], [])
                self.assertEqual(status, 0, report.get("failure"))

    def test_failed_command_and_timeout_cannot_be_recorded_as_passed(self):
        with tempfile.TemporaryDirectory() as folder:
            harness = Harness(Path(folder), dict(os.environ))
            with self.assertRaises(ValueError):
                harness.command("nonzero", [sys.executable, "-c", "raise SystemExit(7)"])
            with self.assertRaises(ValueError):
                harness.command("timeout", [sys.executable, "-c", "import time; time.sleep(30)"], timeout=.05)
            self.assertEqual(harness.commands[0]["exit_code"], 7)
            self.assertTrue(harness.commands[1]["timed_out"])
            self.assertEqual([row["passed"] for row in harness.checks], [False, False])

    def test_cleanup_reaps_only_owned_process_group_and_retains_actual_log(self):
        with tempfile.TemporaryDirectory() as folder:
            harness = Harness(Path(folder), dict(os.environ))
            owned = harness.start("owned", [sys.executable, "-u", "-c", "import time; print('owned'); time.sleep(30)"])
            harness.cleanup()
            self.assertIsNotNone(owned["process"].poll())
            self.assertTrue(owned["stdout"].closed)
            self.assertIn("stdout_sha256", owned["row"])

    def test_manager_timeout_retires_its_child_with_the_group(self):
        script = """import os, signal, sys
signal.signal(signal.SIGTERM, signal.SIG_IGN)
writer = int(sys.argv[1])
if os.fork() == 0:
    os.write(writer, b'R')
else:
    os.close(writer)
signal.pause()
"""
        with tempfile.TemporaryDirectory() as folder, Harness(Path(folder), {}) as harness:
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb", buffering=0) as child:
                try:
                    owned = harness.start("manager", [sys.executable, "-c", script, str(writer)],
                                          pass_fds=(writer,), manages_children=True)
                finally:
                    os.close(writer)
                self.assertEqual(select.select([child], [], [], 5)[0], [child])
                self.assertEqual(child.read(1), b"R")
                with self.assertRaisesRegex(ValueError, "manager-graceful-exit"):
                    harness.finish(owned, timeout=0)
                self.assertTrue(owned["row"]["forced_kill"])
                self.assertEqual(select.select([child], [], [], 5)[0], [child])
                self.assertEqual(child.read(1), b"")

    @unittest.skipUnless(hasattr(os, "waitid") and hasattr(os, "WNOWAIT"), "waitid without reaping is unavailable")
    def test_arm_cleanup_retires_child_after_unexpected_manager_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            harness = ArmHarness(Path(folder), dict(os.environ))
            reader, writer = os.pipe()
            try:
                script = """import subprocess, sys
subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(6)'], pass_fds=(int(sys.argv[1]),))
raise SystemExit(7)
"""
                owned = harness.start("manager", [sys.executable, "-c", script, str(writer)], pass_fds=(writer,))
                os.close(writer)
                writer = None
                self.assertEqual(wait_for_manager_exit(owned["process"]).si_status, 7)
                self.assertFalse(select.select([reader], [], [], 0)[0])
                harness.cleanup()
                self.assertEqual(harness.cleanup_errors, [])
                self.assertEqual(owned["row"]["exit_code"], 7)
                self.assertEqual(select.select([reader], [], [], 2)[0], [reader])
                self.assertEqual(os.read(reader, 1), b"")
            finally:
                harness.cleanup()
                if writer is not None:
                    os.close(writer)
                os.close(reader)

    def test_actual_watch_stdout_must_match_in_order(self):
        with tempfile.TemporaryDirectory() as folder:
            harness = Harness(Path(folder), dict(os.environ))
            watcher = harness.start("watch-unit", [sys.executable, "-u", "-c", "import signal,time; signal.signal(signal.SIGTERM,lambda *_:exit(0)); print(55); print(57); time.sleep(30)"], watch=True)
            try:
                harness.watch_line(watcher, "first-value", 55)
                with self.assertRaises(ValueError):
                    harness.watch_line(watcher, "second-value", 99)
                self.assertEqual(watcher["out_path"].read_bytes().splitlines(), [b"55", b"57"])
            finally:
                harness.cleanup()

    def test_image_coverage_distinguishes_verified_epochs_from_one_shot_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            harness = Harness(output, {}, images=object())
            binary, library = output / "actor", output / "library"
            binary.write_bytes(b"staged actor")
            library.write_bytes(b"original library")
            binary_ref, library_ref = artifact(binary, output), artifact(library, output)
            staged = {"actor": {"snapshot": str(binary), "sha256": binary_ref["sha256"]}}
            phase = {"binary": binary_ref, "loaded_files": {"library": library_ref["sha256"]},
                     "mapped_files": [{"device": [8, 1], "inode": 2, "artifact": binary_ref},
                                      {"device": [8, 1], "inode": 3, "artifact": library_ref}]}
            row = {"stdout": "daemon.stdout", "one_shot": False, "argv": [str(binary)],
                   "exit_code": 0, "ready_images": phase, "pre_stop_images": copy.deepcopy(phase)}
            harness.commands.extend([row, {"stdout": "get.stdout", "one_shot": True}])
            harness.diagnostics["commands"].append(
                {"stdout": "known-variance.stdout", "one_shot": False, "exit_code": -signal.SIGKILL}
            )

            result = harness.image_coverage(staged, normal_passed=True)
            self.assertEqual(result["status"], "matched-long-lived-actors")
            self.assertEqual(result["matched_long_lived"], ["daemon.stdout"])
            self.assertEqual(result["unobserved_one_shot"], ["get.stdout"])
            self.assertEqual(result["excluded_diagnostic"], ["known-variance.stdout"])
            self.assertEqual(harness.image_coverage(staged, normal_passed=False)["status"], "incomplete")
            self.assertEqual(Harness(output, {}).image_coverage({}, True), {"status": "not-requested"})

            for change, reason in [
                ({"pre_stop_images": {"unavailable": "process already exited"}}, "missing live"),
                ({"pre_stop_images": {**phase, "mapped_files": []}}, "changed between"),
                ({"argv": [str(library)]}, "differs from the staged actor"),
                ({"forced_kill": True}, "missing normal actor exit"),
            ]:
                with self.subTest(reason=reason), patch.dict(row, change):
                    result = harness.image_coverage(staged, normal_passed=True)
                    self.assertEqual(result["status"], "incomplete")
                    self.assertIn(reason, result["failures"][0]["reason"])
            library.write_bytes(b"replacement")
            result = harness.image_coverage(staged, normal_passed=True)
            self.assertEqual(result["status"], "incomplete")
            self.assertIn("retained mapped-file bytes changed", result["failures"][0]["reason"])

    def test_config_is_bound_to_arguments_and_log_drift_cannot_replace_original_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            harness = StatisticsHarness(output, dict(os.environ))
            configuration = output / "active.conf"
            harness.retain_config(configuration, output / "socket", output / "database", "retained.conf")
            argv = [sys.executable, "-c", "print('original')", "-c", str(configuration)]
            harness.command("configured", argv)
            row = harness.commands[0]
            self.assertEqual(row["configuration"], artifact(output / "retained.conf", output))
            self.assertTrue(harness.configurations_unchanged())
            configuration.write_bytes(b"edited")
            self.assertFalse(harness.configurations_unchanged())

            original = row["stdout_sha256"]
            (output / row["stdout"]).write_bytes(b"edited output\n")
            harness.cleanup()
            self.assertEqual(row["stdout_sha256"], original)
            self.assertTrue(any("retained log changed" in item["error"] for item in harness.cleanup_errors))


class BootstrapBuildTools(unittest.TestCase):
    def test_download_fallback_requires_a_transport_failure_and_the_same_hash(self):
        urls = ("https://primary.invalid/archive", "https://mirror.invalid/archive")
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "source.tar.gz"
            archive.write_bytes(b"pinned bytes")
            expected = bootstrap_dependencies.digest(archive)
            archive.unlink()
            attempts = []

            def run(name, command, *, check):
                self.assertFalse(check)
                self.assertFalse(archive.exists())
                self.assertIn("--retry-all-errors", command)
                self.assertIn("--retry-max-time", command)
                url = command[-1]
                attempts.append(url)
                archive.write_bytes(b"partial" if url == urls[0] else b"pinned bytes")
                return 28 if url == urls[0] else 0

            package = bootstrap_dependencies.download("test", expected, urls, archive, run)
            self.assertEqual(attempts, list(urls))
            self.assertEqual(package, {"name": "test", "url": urls[1], "archive_sha256": expected})

            def transfer_wrong_bytes(*args, **kwargs):
                archive.write_bytes(b"wrong bytes")
                return 0

            successful_transfer = unittest.mock.Mock(side_effect=transfer_wrong_bytes)
            archive.unlink()
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                bootstrap_dependencies.download("test", expected, urls, archive, successful_transfer)
            successful_transfer.assert_called_once()
            self.assertFalse(archive.exists())

    def test_cached_archives_are_verified_before_use_and_replaced_if_corrupt(self):
        url = "https://primary.invalid/archive"
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "source.tar.gz"
            archive.write_bytes(b"pinned bytes")
            expected = bootstrap_dependencies.digest(archive)

            def transfer(*args, **kwargs):
                self.assertFalse(archive.exists())
                archive.write_bytes(b"pinned bytes")
                return 0

            run = unittest.mock.Mock(side_effect=transfer)
            bootstrap_dependencies.download("test", expected, (url,), archive, run)
            run.assert_not_called()

            archive.write_bytes(b"wrong bytes")
            bootstrap_dependencies.download("test", expected, (url,), archive, run)
            run.assert_called_once()
            self.assertEqual(bootstrap_dependencies.digest(archive), expected)

    def test_rejected_wheel_cannot_fall_back_to_unhashed_build_tools_or_start_c_builds(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder).resolve() / "private-build"
            commands = []

            def run(command, **options):
                commands.append(command)
                options["stdout"].write(b"controlled installer result\n")
                return int("pip" in command)

            with patch.object(bootstrap_dependencies.platform, "system", return_value="Linux"), \
                    patch.object(bootstrap_dependencies, "run_build_command", side_effect=run), \
                    contextlib.redirect_stdout(io.StringIO()):
                status = bootstrap_dependencies.bootstrap(output, 2)
            self.assertEqual(status, 1)
            self.assertEqual(len(commands), 2)
            install = commands[1]
            self.assertEqual(install[:5], [str(output / "venv/bin/python"), "-m", "pip", "install", "--disable-pip-version-check"])
            for option in ("--require-hashes", "--only-binary=:all:", "--no-deps"):
                self.assertIn(option, install)
            requirements = Path(install[install.index("--requirement") + 1])
            self.assertEqual(requirements.name, "requirements-build.txt")
            receipt = json.loads((output / "dependency-result.json").read_text())
            self.assertEqual(receipt["status"], "failed")
            self.assertEqual(receipt["commands"][-1]["name"], "build-tools")
            self.assertEqual(receipt["commands"][-1]["exit_code"], 1)
            self.assertEqual(receipt["build_tools_requirements"]["sha256"], bootstrap_dependencies.digest(requirements))
            self.assertEqual(receipt["packages"], [])

    def test_unsupported_host_is_rejected_before_installing_anything(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder).resolve() / "private-build"
            with patch.object(bootstrap_dependencies.platform, "system", return_value="Windows"), \
                    patch.object(bootstrap_dependencies, "run_build_command") as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                status = bootstrap_dependencies.bootstrap(output, 2)
            self.assertEqual(status, 1)
            run.assert_not_called()
            receipt = json.loads((output / "dependency-result.json").read_text())
            self.assertEqual(receipt["status"], "failed")
            self.assertIn("supports macOS, Linux and FreeBSD", receipt["failure"])

    def test_freebsd_requires_both_native_tools_and_gnu_make_before_running_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cases = (({}, "native pair is required on FreeBSD"),
                     ({"meson": root / "meson"}, "specify both"),
                     ({"meson": root / "meson", "ninja": root / "ninja"}, "require GNU make"))
            with patch.object(bootstrap_dependencies.platform, "system", return_value="FreeBSD"), \
                    patch.object(bootstrap_dependencies.shutil, "which", return_value=None), \
                    patch.object(bootstrap_dependencies, "run_build_command") as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                for index, (tools, expected) in enumerate(cases):
                    with self.subTest(tools=tools):
                        output = root / str(index)
                        self.assertEqual(bootstrap_dependencies.bootstrap(output, 2, **tools), 1)
                        receipt = json.loads((output / "dependency-result.json").read_text())
                        self.assertIn(expected, receipt["failure"])
                run.assert_not_called()

    def test_freebsd_native_tools_are_recorded_and_c_dependencies_use_gmake(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            output = root / "deps"
            paths = {name: root / name for name in ("meson", "ninja", "gmake")}
            for name, path in paths.items():
                path.write_text(name)
                path.chmod(0o700)
            commands = []

            def run(command, **options):
                commands.append(command)
                options["stdout"].write(b"recorded native tool\n")
                if command == [str(paths["gmake"]), "install"]:
                    metadata = output / "prefix/lib/pkgconfig"
                    metadata.mkdir(parents=True)
                    for name in ("libsodium", "jansson", "libmicrohttpd"):
                        (metadata / f"{name}.pc").write_text(name)
                return 0

            with patch.object(bootstrap_dependencies.platform, "system", return_value="FreeBSD"), \
                    patch.object(bootstrap_dependencies.shutil, "which", return_value=str(paths["gmake"])), \
                    patch.object(bootstrap_dependencies, "PACKAGES", (("fixture", "hash", ()),)), \
                    patch.object(bootstrap_dependencies, "download", return_value={"name": "fixture"}), \
                    patch.object(bootstrap_dependencies, "unpack"), \
                    patch.object(bootstrap_dependencies, "run_build_command", side_effect=run), \
                    contextlib.redirect_stdout(io.StringIO()):
                status = bootstrap_dependencies.bootstrap(output, 2, meson=paths["meson"], ninja=paths["ninja"])
            self.assertEqual(status, 0)
            self.assertEqual(commands[:2], [[str(paths[name]), "--version"] for name in ("meson", "ninja")])
            self.assertEqual(commands[3:], [[str(paths["gmake"]), "-j", "2"], [str(paths["gmake"]), "install"]])
            receipt = json.loads((output / "dependency-result.json").read_text())
            self.assertNotIn("build_tools_requirements", receipt)
            self.assertFalse((output / "venv").exists())
            for name in ("meson", "ninja"):
                self.assertEqual(receipt[name], str(paths[name]))
                self.assertEqual(receipt["native_build_tools"][name]["sha256"], bootstrap_dependencies.digest(paths[name]))


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun else 1)
