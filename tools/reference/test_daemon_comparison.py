"""Controls for comparison results and input binding, without reference daemons."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from build_reference import BUILD_ORIGINS, library_pairs, sha256, stage_libraries
from reference.build_targets import STATISTICS_TARGETS
from daemon_compare.cases import comparison_case, execute
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.inputs import ClientServiceComparison, ReferenceBuild, executable_inputs, staged_inputs, verify_digests
from daemon_compare.processes import CommandLogs, Harness
import nat_auto
from nat_auto import (SUCCESS, c_api_proposal, c_client_reply, config_values,
                      rust_client_proposals, write_configs)
from secretsharing_singleton import CALLBACKS, caller_peer
from statistics_runtime import listener_environments


class ComparisonControls(unittest.TestCase):
    def test_singleton_transcript_binds_roster_identity_and_all_callbacks(self):
        peer = b"1" + b"0" * 51
        prefix = b"OPEN singleton roster=explicit peer="
        transcript = prefix + peer + b"\n" + CALLBACKS
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "caller.log"
            output.write_bytes(transcript)
            self.assertEqual(caller_peer(output, "explicit"), peer)
            for invalid in (transcript.replace(b"explicit", b"empty"),
                            transcript.replace(peer, b"0" * 52), transcript.replace(peer, peer[:-1] + b"1"),
                            transcript[:transcript.index(b"DECRYPTED")], transcript + b"extra\n"):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    output.write_bytes(invalid)
                    caller_peer(output, "explicit")

    def report(self, run):
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(output=Path(directory) / "results")
            result = execute(args, "tool-control", run, "directions", DIRECTIONS)
            self.assertEqual(result, json.loads((args.output / "result.json").read_bytes()))
            return result

    def test_command_stdin_passes_exact_bytes_and_records_the_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "records" / "input"
            fixture.parent.mkdir()
            payload = b"example A 1h 192.0.2.1\n\x00\xff\n"
            fixture.write_bytes(payload)
            argv = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
            report = {}
            with Harness(root, {}, report=report) as harness:
                logs = harness.command_logs("import", argv, stdin=fixture)
                empty = harness.command_logs("no-input", argv)
            self.assertEqual(logs.stdout.read_bytes(), payload)
            self.assertEqual(report["commands"][0]["stdin"], {
                "path": "records/input", "sha256": sha256(fixture),
            })
            self.assertEqual(empty.stdout.read_bytes(), b"")
            self.assertNotIn("stdin", report["commands"][1])

    def test_command_stdin_rejects_fifo_and_paths_outside_the_harness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output"
            output.mkdir()
            fifo = output / "fifo"
            os.mkfifo(fifo)
            external = root / "external"
            external.touch()
            link = output / "link"
            link.symlink_to(external)
            with Harness(output, {}) as harness:
                for path in (fifo, external, link):
                    with self.subTest(path=path), self.assertRaisesRegex(ValueError, "regular file under the harness"):
                        harness.command_logs("bad-stdin", [sys.executable], stdin=path)
                self.assertTrue(all("pid" not in row and "launch_failure" in row for row in harness.commands))

    def test_failed_direction_does_not_hide_the_other_observation(self):
        def run(_args, report):
            for name in DIRECTIONS:
                with comparison_case(report["directions"], name):
                    if name == DIRECTIONS[0]:
                        raise ValueError("missing protocol reply")

        result = self.report(run)
        self.assertEqual(result["status"], "failed")
        first, second = (result["directions"][name] for name in DIRECTIONS)
        self.assertIn("missing protocol reply", first["failure"])
        self.assertEqual((first["status"], second["status"]), ("failed", "passed"))

    def test_missing_case_interruption_and_input_drift_cannot_pass(self):
        for outcome in ("missing", "interrupted", "drift", "complete"):
            def run(_args, report):
                for name in DIRECTIONS:
                    with comparison_case(report["directions"], name):
                        if outcome == "interrupted":
                            raise InterruptedError("cancelled")
                    if outcome == "missing":
                        return
                if outcome == "drift":
                    raise ValueError("receipt changed after the run")

            with self.subTest(outcome=outcome):
                result = self.report(run)
                self.assertEqual(result["status"], "passed" if outcome == "complete" else "failed")
                if outcome in {"missing", "interrupted"}:
                    self.assertEqual(result["directions"][DIRECTIONS[1]]["status"], "pending")
                if outcome in {"drift", "interrupted"}:
                    self.assertIn("failure", result)

    def test_role_and_loader_environment_follow_the_selected_actors(self):
        c = SimpleNamespace(executables={"client": Path("c-cli"), "service": Path("c-svc")},
                            environment={"LD_LIBRARY_PATH": "/staged/lib"})
        actors = ClientServiceComparison(c, Path("rs-cli"), Path("rs-svc"))
        private = {"HOME": "/private"}
        for name, executables, environments in (
            ("C-to-Rust", ("c-cli", "rs-svc"), (private | c.environment, private)),
            ("Rust-to-C", ("rs-cli", "c-svc"), (private, private | c.environment)),
        ):
            pair = actors.pair(name)
            self.assertEqual((str(pair.client), str(pair.service)), executables)
            self.assertEqual(pair.environments(private), environments)
        with self.assertRaisesRegex(ValueError, "cannot replace"):
            actors.bind(None, {}, rust_client=Path("helper"))
        with self.assertRaisesRegex(ValueError, "unknown client/service direction"):
            actors.pair("unknown")

    def test_statistics_listeners_use_only_the_official_actors_installed_defaults(self):
        reference = SimpleNamespace(executables={"client": Path("c-cli"), "service": Path("c-svc")},
                                    environment={"GNUNET_PREFIX": "/staged", "LD_LIBRARY_PATH": "/staged/lib"})
        actors = ClientServiceComparison(reference, Path("rs-cli"), Path("rs-svc"))
        for direction in DIRECTIONS:
            with self.subTest(direction=direction), tempfile.TemporaryDirectory() as tmp, patch.dict(
                    os.environ, {"GNUNET_BASE_CONFIG": "/host/config", "GNUNET_PREFIX": "/host/prefix",
                                 "LD_LIBRARY_PATH": "/host/lib", "LISTEN_FDS": "3"}):
                pair = actors.pair(direction)
                client, service = listener_environments(pair, Path(tmp))
                official, rust = (client, service) if pair.c_client else (service, client)
                self.assertNotIn("GNUNET_BASE_CONFIG", official)
                self.assertEqual(official["GNUNET_PREFIX"], "/staged")
                self.assertEqual(official["LD_LIBRARY_PATH"], "/staged/lib")
                self.assertNotIn("GNUNET_PREFIX", rust)
                self.assertNotIn("LD_LIBRARY_PATH", rust)
                self.assertTrue(Path(rust["GNUNET_BASE_CONFIG"]).is_relative_to(tmp))
                self.assertTrue(Path(rust["GNUNET_BASE_CONFIG"]).is_dir())
                self.assertNotIn("LISTEN_FDS", client)
                self.assertNotIn("LISTEN_FDS", service)

    def test_copy_of_c_program_cannot_supply_the_rust_side_of_a_comparison(self):
        with tempfile.TemporaryDirectory() as tmp, patch("daemon_compare.inputs.source_revision", return_value="head"):
            root = Path(tmp)
            official, other = root / "c", root / "renamed"
            for executable in (official, other):
                executable.write_bytes(b"reference program")
                executable.chmod(0o700)
            reference = ReferenceBuild(root / "receipt", b"", {}, {}, "statistics", {},
                                       {"client": official}, {"client": official}, {official: sha256(official)})
            with self.assertRaisesRegex(ValueError, "rust_statistics is a copy of an official C executable"):
                reference.bind(root, {}, {"rust_statistics": other})

    def test_wrong_origin_and_swapped_or_missing_roles_fail_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "build.json"
            receipt.write_text(json.dumps({"kind": BUILD_ORIGINS["pinned"]}))
            with self.assertRaisesRegex(ValueError, "expected a published"):
                ReferenceBuild.load(receipt, "statistics", expected_origin="published")
        build, prefix = Path("/build"), Path("/prefix")
        targets = STATISTICS_TARGETS
        rows = {role: {"built_path": build / spec.build_path,
                       "path": prefix / spec.install_dir / Path(spec.build_path).name, "sha256": "digest"}
                for role, spec in targets.items()}
        with self.assertRaisesRegex(ValueError, "roles do not match"):
            executable_inputs({"client": rows["client"]}, targets, build, prefix)
        with self.assertRaisesRegex(ValueError, "wrong executable"):
            executable_inputs(dict(rows, service=rows["client"]), targets, build, prefix)

    def test_nat_auto_api_checks_callback_status_and_every_proposed_value(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, endpoint = root / "client.conf", root / "nat-auto.sock"
            write_configs(root / "service.conf", config, root, endpoint, True)
            values = config_values(config.read_bytes())
            for section in ("nat", "nat-auto"):
                self.assertEqual(values[section, "unixpath"], str(endpoint))
                self.assertEqual(values[section, "port"], "0")
            self.assertEqual(values["nat", "enable_upnp"], "NO")
            yes = b"[NAT]\nENABLE_UPNP = YES\n"
            empty = b"[PATHS]\n\n"
            change = {("nat", "enable_upnp"): "YES"}
            for status, payload, expected, error in (
                (b"status=1 type=0", yes, change, None),
                (b"status=1 type=0", empty, {}, None),
                (b"status=1 type=0", empty, change, "proposal"),
                (b"status=1 type=0", yes, {}, "proposal"),
                (b"status=1 type=0", yes + b"[other]\nextra=YES\n", change, "proposal"),
                (b"status=2 type=0", yes, change, "received-reply"),
                (b"status=1 type=1", yes, change, "received-reply"),
            ):
                with self.subTest(payload=payload, expected=expected, status=status), Harness(root, {}) as harness, patch.object(
                        harness, "command", return_value=status + b"\n" + payload) as command:
                    if error is None:
                        c_api_proposal(harness, "probe", "c-client", config, expected)
                    else:
                        with self.assertRaisesRegex(ValueError, "probe-" + error):
                            c_api_proposal(harness, "probe", "c-client", config, expected)
                    self.assertEqual(command.call_args.args[1], ["c-client", "-c", config, "-L", "ERROR"])

    def test_nat_auto_rust_repeat_rejects_an_in_place_rewrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "client.conf"
            config.write_bytes(b"[nat]\nENABLE_UPNP=YES\n")

            def command(name, _args):
                logs = CommandLogs(root / "stdout", root / "stderr")
                diagnostics = [SUCCESS]
                if name == "repeat":
                    before = config.stat()
                    config.write_bytes(config.read_bytes())
                    os.utime(config, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
                    logs.stdout.write_bytes(b"")
                else:
                    logs.stdout.write_bytes(b"ENABLE_UPNP: NO\n")
                    diagnostics.append(b"* Suggested configuration changes:")
                if name == "publish":
                    config.write_bytes(b"[nat]\nENABLE_UPNP=NO\n")
                    diagnostics.append(b"* Wrote updated configuration to `" + os.fsencode(config) + b"'")
                logs.stderr.write_bytes(b"\n".join(diagnostics))
                return logs

            with Harness(root, {}) as harness, patch.object(harness, "command_logs", command):
                with self.assertRaisesRegex(ValueError, "repeat-keeps-configuration"):
                    rust_client_proposals(harness, [], config, {})

    def test_only_the_c_caller_direction_requires_the_public_api_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(output=Path(directory))
            report = {"directions": {name: {"status": "pending"} for name in DIRECTIONS}}
            with (patch.object(nat_auto, "client_service_comparison") as setup,
                  patch.object(nat_auto, "C_PROBE") as probe, patch.object(nat_auto, "case") as compare):
                actors = setup.return_value.__enter__.return_value
                actors.pair.side_effect = lambda name: SimpleNamespace(c_client=name == "C-to-Rust")
                probe.build.side_effect = ValueError("compiler unavailable")
                nat_auto.run(args, report)
            self.assertEqual(report["directions"]["C-to-Rust"]["status"], "failed")
            self.assertEqual(report["directions"]["Rust-to-C"]["status"], "passed")
            compare.assert_called_once()
            self.assertEqual(compare.call_args.args[0], args.output / "Rust-to-C")
            self.assertIsNone(compare.call_args.args[-1])

    def test_nat_auto_c_client_requires_decoded_reply_even_after_exit_zero(self):
        for label, stderr, accepted in (("success", SUCCESS, True), ("IPC error", b"IPC failed", False),
                                        ("wrong classification", SUCCESS[:-1] + b"1", False)):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config = root / "client.conf"
                config.write_text("[nat]\nENABLE_UPNP = NO\n")
                report = {}
                with Harness(root, {}, report=report) as harness:
                    # Controlled client output checks the observer, not the C protocol.
                    args = [sys.executable, "-c", "import sys; print(sys.argv[1], file=sys.stderr)", stderr.decode()]
                    if accepted:
                        c_client_reply(harness, args, config, {}, report)
                        self.assertEqual(report["publication_observations"]["publish"]["publication"], "not-published")
                    else:
                        with self.assertRaisesRegex(ValueError, "successful-unclassified-reply"):
                            c_client_reply(harness, args, config, {}, report)
                    self.assertEqual(report["commands"][0]["exit_code"], 0)

    def test_nat_auto_c_client_publishes_only_the_proposed_value(self):
        initial = b"[nat]\nENABLE_UPNP = NO\n[fixture]\nsentinel = keep\n"
        published = b"[fixture]\nsentinel=keep\n[NAT]\nenable_upnp=YES\n"
        for label, phase, data, failure in (
            ("publication", "publish", published, None),
            ("missing user value", "publish", b"[nat]\nENABLE_UPNP=YES\n", "only-enable-upnp-changed"),
            ("wrong proposal value", "publish", published.replace(b"YES", b"NO"), "only-enable-upnp-changed"),
            ("identical replacement", "publish", initial, "only-enable-upnp-changed"),
            ("in-place rewrite", "publish", initial, "only-enable-upnp-changed"),
            ("preview replacement", "preview", initial, "preview-keeps-configuration"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config, replacement = root / "client.conf", root / "replacement"
                config.write_bytes(initial)
                logs = CommandLogs(root / "stdout", root / "stderr")
                logs.stdout.write_bytes(b"ENABLE_UPNP: YES\n")
                logs.stderr.write_bytes(SUCCESS + b"\n")

                def command(name, _options):
                    if name == phase:
                        if label == "in-place rewrite":
                            before = config.stat()
                            config.write_bytes(data)
                            os.utime(config, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
                        else:
                            replacement.write_bytes(data)
                            replacement.replace(config)
                    return logs

                report, configurations = {}, {}
                with Harness(root, {}, report=report) as harness, patch.object(harness, "command_logs", command):
                    if failure:
                        with self.assertRaisesRegex(ValueError, failure):
                            c_client_reply(harness, [], config, configurations, report)
                    else:
                        c_client_reply(harness, [], config, configurations, report)
                row = report["publication_observations"][phase]
                self.assertEqual(row["configuration_replaced"], label != "in-place rewrite")
                if phase == "publish":
                    self.assertEqual(row["publication"], "invalid" if failure else "published")
                self.assertEqual((root / configurations["client_after_" + phase]["path"]).read_bytes(), data)

    def test_nat_auto_c_client_rejects_an_unexpected_displayed_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "client.conf"
            config.write_bytes(b"[nat]\nENABLE_UPNP=NO\n")
            logs = CommandLogs(root / "stdout", root / "stderr")
            logs.stdout.write_bytes(b"ENABLE_UPNP: YES\nUSE_STUN: YES\n")
            logs.stderr.write_bytes(SUCCESS + b"\n")
            with Harness(root, {}) as harness, patch.object(harness, "command_logs", return_value=logs):
                with self.assertRaisesRegex(ValueError, "preview-proposal-display"):
                    c_client_reply(harness, [], config, {}, {})

    def test_staged_library_set_binds_each_link_and_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build, prefix = root / "build", root / "prefix"
            build.mkdir()
            library = build / "libexample.so.1"
            library.write_bytes(b"library")
            (build / "libexample.so").symlink_to(library.name)
            families = ((".", "libexample"),)
            rows = stage_libraries(build, prefix, families)

            def inputs(rows):
                return {Path(row["path"]): row["sha256"]
                        for row in staged_inputs(rows, library_pairs(build, prefix, families))}

            digests = inputs(rows)
            self.assertIn(library, digests)
            verify_digests(digests)
            with self.assertRaisesRegex(ValueError, "do not match"):
                inputs(rows[:-1])
            library.write_bytes(b"changed after staging")
            with self.assertRaisesRegex(ValueError, "input changed"):
                verify_digests(digests)
            link = prefix / "lib/libexample.so"
            link.unlink()
            link.symlink_to(library)
            with self.assertRaisesRegex(ValueError, "link differs"):
                inputs(rows)


if __name__ == "__main__":
    unittest.main()
