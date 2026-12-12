from configparser import ConfigParser
from hashlib import sha256, sha512
import json
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from daemon_compare.frame_relay import Direction, RelayAction
from daemon_compare.gns_local_contract import (
    CHECKS, IMAGE_PHASES, PROFILE, RUST_LOG_TARGETS, STATISTICS_WATCH_BUILD, daemon_roles,
)
from daemon_compare.gns_publication import PublicationTrace, Replacement
from daemon_compare.gns_query_output import lookup_answers
from daemon_compare import gns_peer_contract as peer, namestore_wire as ns
from daemon_compare.inputs import verify_digests
from daemon_compare.processes import Harness
from daemon_compare.profiles import PROFILES
from reference.build_targets import OPTIONAL_ACTORS
from gns_daemons import (
    DELEGATION_ZONE, RECORDS, RESOLUTION_SERVICES, SERVICE_ORDER, ZONE, DelegatedZone, Delegation,
    PeerConfig, PeerHarness, bind_native_rust_build, bind_statistics_watch_build, check_delegations,
    exact_private_records, require_images, stage_delegations, wait_for_cache, write_configs,
)
from test_namestore_wire import KEY, LABEL, PRIVATE_A, RID, TOMBSTONE, frame


def read_config(path):
    config = ConfigParser(interpolation=None)
    with path.open(encoding="utf-8") as stream:
        config.read_file(stream)
    return config


class GnsProfileTests(TestCase):
    def test_peer_cli_evidence_binds_spawned_configuration_and_transcripts(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary)
            config, records = output / "peer.conf", output / peer.IMPORT_FILENAME
            config.write_bytes(b"[gns]\n")
            records.write_bytes(peer.import_bytes())
            actual_argv = ["/gnunet-gns", "-c", str(config)]
            trace = {"pid": 43, "program": actual_argv[0], "exit_code": 3,
                     "images": {"executed": {"argv": actual_argv}, "exiting": {}}}
            process = Mock(pid=42)
            process.poll.return_value = process.wait.return_value = 3

            def popen(wrapper, *, stdin, stdout, stderr, **_):
                self.assertEqual(wrapper[wrapper.index("--") + 1:], actual_argv)
                self.assertEqual(stdin.read(), records.read_bytes())
                stdout.write(b"stdout")
                stderr.write(b"stderr")
                receipt = wrapper[wrapper.index("--single-receipt") + 1]
                receipt.write_text(json.dumps(trace), encoding="utf-8")
                return process

            images = Mock(output=output)
            with patch("daemon_compare.processes.subprocess.Popen", side_effect=popen):
                with PeerHarness(output, {}, images) as harness:
                    configuration = harness.record_configuration(config)
                    harness.command_logs("peer-test", actual_argv, expected=3, stdin=records)
                    trace["images"]["executed"]["argv"] = ["/replacement"]
                    with self.assertRaisesRegex(ValueError, "does not match its invocation"):
                        harness.command_logs("peer-rejected", actual_argv, expected=3, stdin=records)
            row = harness.commands[0]
            self.assertEqual((row["pid"], row["supervisor_pid"], row["exit_code"]), (43, 42, 3))
            self.assertEqual(row["argv"], actual_argv)
            self.assertEqual(row["configuration"], configuration)
            self.assertEqual(row["stdin"], {"path": records.name, "sha256": sha256(records.read_bytes()).hexdigest()})
            self.assertEqual(row["stdout_sha256"], sha256(b"stdout").hexdigest())
            self.assertEqual(row["stderr_sha256"], sha256(b"stderr").hexdigest())
            self.assertNotIn("exec_trace", harness.commands[1])

    def test_local_profile_has_no_peer_or_delegation_checks(self):
        profile = PROFILES[PROFILE]
        self.assertEqual(profile.cases, ("C-to-Rust", "Rust-to-C"))
        self.assertEqual(profile.reference_profile, "gns")
        for direction in profile.cases:
            self.assertEqual(profile.checks[direction, "local"], CHECKS)
            self.assertNotIn("delegate-pkey-key-exact", profile.checks[direction, "local"])
            self.assertIn("delegate-pkey-key-exact", PROFILES["gns"].checks[direction, "local"])

    def test_image_capture_requires_the_original_actors_in_both_phases(self):
        for expected, phases in ((daemon_roles("C-to-Rust"), IMAGE_PHASES),
                                 (peer.daemon_roles("c"), peer.IMAGE_PHASES),
                                 (peer.daemon_roles("rust"), peer.IMAGE_PHASES)):
            with self.subTest(first_actor=next(iter(expected.values())), phases=phases):
                self.check_images(expected, phases)

    def check_images(self, expected, phases):
        with TemporaryDirectory() as temporary:
            output = Path(temporary)
            participants, commands = {}, []
            for name, role in expected.items():
                data = role.encode("ascii")
                path = output / role
                path.write_bytes(data)
                binary = {"path": role, "sha256": sha256(data).hexdigest()}
                participants[role] = binary | {"path": str(path)}
                argv = [str(path), "-c", "original.conf"]
                live = {"mapped_files": [{"artifact": binary}], "argv": argv, "binary": binary, "loaded_files": {}}
                commands.append({"name": name, "argv": argv, "one_shot": False, **dict.fromkeys(phases, live)})
            commands.append({"name": "lookup-a", "one_shot": True})
            row = {"commands": commands}
            images = SimpleNamespace(output=output)
            require_images(images, row, expected, participants, phases)
            self.assertEqual(row["linux_image_capture"], {"status": "matched", "matched": expected,
                                                         "unobserved_one_shot": ["lookup-a"]})
            prior = commands[0].pop(phases[1])
            with self.assertRaisesRegex(ValueError, "missing or changed GNS daemon images"):
                require_images(images, row, expected, participants, phases)
            commands[0][phases[1]] = prior
            with patch.dict(participants[expected[commands[0]["name"]]], {"sha256": "f" * 64}):
                with self.assertRaisesRegex(ValueError, "missing or changed GNS daemon images"):
                    require_images(images, row, expected, participants, phases)
            with patch.dict(prior, {"mapped_files": []}):
                with self.assertRaisesRegex(ValueError, "inconsistent GNS mapped-file inventory"):
                    require_images(images, row, expected, participants, phases)
            commands.pop(0)
            with self.assertRaisesRegex(ValueError, "unexpected GNS daemon set"):
                require_images(images, row, expected, participants, phases)

    def test_local_statistics_keeps_the_original_watch_build_and_binary_bound(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "C-to-Rust" / "build-result.json"
            original.parent.mkdir()
            statistics = root / "gnunet-service-statistics"
            statistics.write_bytes(b"original binary")
            data = json.dumps({"exit_code": 0, "binary": {
                "path": str(statistics), "sha256": sha256(statistics.read_bytes()).hexdigest(),
            }}).encode()
            original.write_bytes(data)
            report = {}
            digests = bind_statistics_watch_build(root, report, original, statistics)
            self.assertEqual(report["statistics_watch_build"], {"path": STATISTICS_WATCH_BUILD,
                                                               "sha256": sha256(data).hexdigest()})
            self.assertEqual((root / STATISTICS_WATCH_BUILD).read_bytes(), data)
            verify_digests(digests)
            statistics.write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "input changed"):
                verify_digests(digests)
            with self.assertRaisesRegex(ValueError, "differs from the original WATCH build"):
                bind_statistics_watch_build(root, {}, original, statistics)

    def test_peer_build_binds_the_original_source_compiler_and_each_running_actor(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            original, output = root / "original", root / "output"
            original.mkdir()
            output.mkdir()

            def put(path, data):
                path.write_bytes(data)
                return {"path": str(path), "sha256": sha256(data).hexdigest()}

            source = original / "build-result.json"
            compiler = original / "rustc-info.txt"
            lockfile = root / "Cargo.lock"
            lock_ref = put(lockfile, b"version = 4\n")
            info = b"host: x86_64-unknown-linux-gnu\n"
            logs, actors, participants, builds = {}, {}, {}, {}
            for role, (_, name, _) in RUST_LOG_TARGETS.items():
                participants[role] = put(original / name, role.encode())
                logs[role] = original / f"{name}.jsonl"
                log = put(logs[role], role.encode() + b"\n")
                builds[role] = log | {"path": f"{name}.cargo.jsonl"}
                actors[role] = {"binary": participants[role].copy(), "cargo_log": log}
            report = {"source_revision": "a" * 40, "participants": participants, "rust_build": builds}
            build = {"schema": 1, "kind": "local-gns-lookup-rust-build", "exit_code": 0,
                     "source_revision": report["source_revision"], "host": {"system": "Linux", "machine": "x86_64"},
                     "actors": actors, "compiler": put(compiler, info), "lockfile": lock_ref,
                     "source_inputs": {"Cargo.lock": lock_ref["sha256"]}}

            role = "rust_service"
            for replaced, field, value, reason in (
                (build, "source_revision", "f" * 40, "source or platform"),
                (build, "actors", {}, "every Rust actor"),
                (actors[role], "binary", participants["rust_client"], "actor differs"),
                (actors[role], "cargo_log", actors["rust_client"]["cargo_log"], "actor differs"),
                (build["source_inputs"], "Cargo.lock", "f" * 64, "lockfile differs"),
                (build["compiler"], "sha256", "f" * 64, "compiler record differs"),
            ):
                with self.subTest(field=field), patch.dict(replaced, {field: value}):
                    put(source, json.dumps(build).encode())
                    with self.assertRaisesRegex(ValueError, reason):
                        bind_native_rust_build(output, report, source, logs, lockfile)
                    self.assertEqual(list(output.iterdir()), [])

            raw = json.dumps(build).encode()
            build_ref = put(source, raw)
            digests = bind_native_rust_build(output, report, source, logs, lockfile)
            for key, path, ref, content in (
                ("rust_native_build", source, build_ref, raw),
                ("rust_compiler", compiler, build["compiler"], info),
            ):
                retained = output / report[key]["path"]
                self.assertEqual(report[key]["sha256"], ref["sha256"])
                self.assertEqual(retained.read_bytes(), content)
                self.assertEqual(digests[path], digests[retained])
            verify_digests(digests)
            (output / report["rust_compiler"]["path"]).write_bytes(b"different compiler")
            with self.assertRaisesRegex(ValueError, "input changed"):
                verify_digests(digests)

    def test_clients_share_only_the_gns_listener(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            official, rust = root / "official", root / "rust"
            official.mkdir()
            rust.mkdir()
            helper = root / "gnunet-arm-spawn-helper"
            c = write_configs(official, official, c_service=True, rust_helper=helper)
            trace = PublicationTrace(rust)
            rs = write_configs(rust, rust, c_service=False, rust_helper=helper, trace=trace)
            for profile, c_service in ((c, True), (rs, False)):
                service, client, arm, client_arm = map(read_config, (
                    profile.service, profile.client, profile.arm, profile.client_arm,
                ))
                self.assertEqual(set(client.sections()), {"PATHS", "arm", "gns"})
                self.assertEqual(client["gns"]["UNIXPATH"], service["gns"]["UNIXPATH"])
                self.assertEqual(client["arm"]["UNIXPATH"], client_arm["arm"]["UNIXPATH"])
                self.assertEqual(service["arm"]["UNIXPATH"], arm["arm"]["UNIXPATH"])
                self.assertNotEqual(client["arm"]["UNIXPATH"], service["arm"]["UNIXPATH"])
                for manager, official_arm in ((arm, c_service), (client_arm, not c_service)):
                    sections = {"PATHS", "arm"} if official_arm else {"PATHS", "arm", "arm-rust"}
                    self.assertEqual(set(manager.sections()), sections)
                    if not official_arm:
                        self.assertEqual(manager["arm-rust"]["SPAWN_HELPER"], str(helper))
                    self.assertFalse(manager["arm"].getboolean("START_ON_DEMAND"))
                self.assertFalse(service["gns"].getboolean("INTERCEPT_DNS"))
                self.assertFalse(service["dhtu-gnunet"].getboolean("ENABLED"))
            self.assertNotEqual(read_config(c.service)["namestore-sqlite"]["FILENAME"],
                                read_config(rs.service)["namestore-sqlite"]["FILENAME"])
            self.assertEqual((c.publisher, c.resolver), (c.service, c.service))
            self.assertIsNone(c.public_resolver)
            normal = read_config(rs.service)
            for path, intercepted in ((rs.publisher, {"namestore": "namestore", "dht": "dht",
                                                     "namecache": "publisher-cache"}),
                                      (rs.resolver, {"namecache": "gns-cache"}),
                                      (rs.public_resolver, {"dht": "gns-dht"})):
                routed = read_config(path)
                for section in ("namestore", "dht", "namecache"):
                    expected = str(trace.path(intercepted[section])) if section in intercepted else normal[section]["UNIXPATH"]
                    self.assertEqual(routed[section]["UNIXPATH"], expected)
            public_resolver, public_client = map(read_config, (rs.public_resolver, rs.public_lookup))
            self.assertTrue(public_resolver["namecache"].getboolean("DISABLE"))
            self.assertEqual(public_resolver["gns"]["UNIXPATH"], public_client["gns"]["UNIXPATH"])
            self.assertNotEqual(public_resolver["gns"]["UNIXPATH"], normal["gns"]["UNIXPATH"])

    def test_concurrent_resolvers_have_distinct_checkpoint_owners(self):
        with TemporaryDirectory() as temporary:
            runtime = Path(temporary)
            files = write_configs(runtime, runtime, c_service=False, rust_helper=runtime / "unused",
                                  trace=PublicationTrace(runtime))
            primary, public, client = map(read_config, (files.resolver, files.public_resolver, files.public_lookup))
            data = Path(primary["PATHS"]["GNUNET_DATA_HOME"])
            self.assertEqual(Path(public["PATHS"]["GNUNET_DATA_HOME"]), data)
            self.assertFalse(primary.has_option("gns-rust", "EXPIRY_DIRECTORY"))
            self.assertFalse(client.has_section("gns-rust"))
            checkpoint = Path(public["gns-rust"]["EXPIRY_DIRECTORY"])
            self.assertEqual(checkpoint.parent, data)
            self.assertNotEqual(checkpoint, data / "gns" / "expiry-rust-v1")
            self.assertTrue(data.is_dir())
            self.assertFalse(checkpoint.exists())

    def test_actors_match_the_official_build_contract(self):
        services = {role for role, _ in (*SERVICE_ORDER, *RESOLUTION_SERVICES)}
        self.assertEqual(services - {"statistics"} | {"client", "identity-cli", "namestore-cli", "arm",
                                                      "dht-get", "dht-hello", "dht-monitor"},
                         set(OPTIONAL_ACTORS["gns"].executables))

    def test_peer_configs_keep_the_resolver_mq_separate_from_its_backend(self):
        with TemporaryDirectory() as temporary:
            runtime = Path(temporary)
            relay = runtime / "relay.sock"
            files = write_configs(runtime, runtime, c_service=True, rust_helper=runtime / "unused",
                                  peer=PeerConfig(6667, relay))
            service, monitor, reader = map(read_config, (files.service, files.publisher, files.public_resolver))
            self.assertEqual(service["dhtu-ip"].getint("UDP_PORT"), 6667)
            self.assertEqual(service["dht"]["UNIXPATH"], str(runtime / "dht.sock"))
            self.assertEqual(monitor["dht"]["UNIXPATH"], str(relay))
            self.assertEqual(reader["dht"]["UNIXPATH"], str(relay))
            self.assertEqual(reader["gns"]["UNIXPATH"], service["gns"]["UNIXPATH"])
            self.assertEqual(reader["namecache"]["UNIXPATH"], service["namecache"]["UNIXPATH"])
            self.assertTrue(reader["namecache"].getboolean("DISABLE"))
            self.assertFalse(service["namecache"].getboolean("DISABLE"))

    def test_private_records_accept_storage_order_and_reject_publication(self):
        private = (b"ipv6.comparison:\n  AAAA 3600000000 [r] 2001:db8::61\n"
                   b"ipv4.comparison:\n  A 3600000000 [r] 192.0.2.61\n")
        self.assertTrue(exact_private_records(private))
        self.assertFalse(exact_private_records(private.replace(b"[r]", b"[pr]", 1)))

    def test_cache_wait_retries_empty_results_and_rejects_wrong_records(self):
        record = RECORDS[0]
        value = (record[2] + "\n").encode("ascii")
        query = Mock(side_effect=[b"", value])
        with patch("gns_daemons.time.sleep"):
            wait_for_cache(query, (record,))
        self.assertEqual(query.call_count, 2)
        with self.assertRaisesRegex(ValueError, "unexpected private GNS value"):
            wait_for_cache(Mock(return_value=value + value), (record,))
        with self.assertRaisesRegex(TimeoutError, "private GNS publication not visible"):
            wait_for_cache(Mock(side_effect=AssertionError("after deadline")), (record,), timeout=0)
        empty = Mock(return_value=b"")
        with patch("gns_daemons.time.sleep"), self.assertRaises(TimeoutError):
            wait_for_cache(empty, (record,), max_attempts=2)
        self.assertEqual(empty.call_count, 2)

    def test_gns_raw_output_accepts_only_official_cli_progress(self):
        progress = b"|\rResolving... /\rResolving... -\rResolving... \\\rResolving... "
        addresses = b"2001:db8::81\n192.0.2.81\n"
        self.assertEqual(lookup_answers(progress + addresses, official_c=True), addresses)
        self.assertEqual(lookup_answers(progress + addresses, official_c=False), progress + addresses)
        self.assertEqual(lookup_answers(addresses + progress, official_c=True), addresses + progress)
        cancelled = b"\nResolution cancelled after 2000 ms\n"
        self.assertEqual(lookup_answers(progress * 5 + cancelled, official_c=True, exit_code=3), b"")
        self.assertEqual(lookup_answers(progress + cancelled, official_c=True), cancelled)
        self.assertEqual(lookup_answers(progress + addresses + cancelled, official_c=True, exit_code=3),
                         addresses + cancelled)

    def test_cache_wait_matches_every_record_at_a_mixed_label(self):
        records = (("mixed", "A", "192.0.2.81"), ("mixed", "AAAA", "2001:db8::81"))
        query = Mock(return_value=b"2001:db8::81\n192.0.2.81\n")
        wait_for_cache(query, records)
        query.assert_called_once_with("cache-mixed-1", "mixed", "ANY")
        for answer in (b"192.0.2.81\n", b"2001:db8::81\n192.0.2.81\n192.0.2.81\n"):
            with self.assertRaisesRegex(ValueError, "unexpected private GNS value"):
                wait_for_cache(Mock(return_value=answer), records)

    def test_delegation_rejects_answer_from_the_wrong_child(self):
        children = (DelegatedZone("PKEY", "A" * 58, "192.0.2.1"),
                    DelegatedZone("EDKEY", "B" * 58, "192.0.2.2"))
        delegation = Delegation("C" * 58, children)
        local_records = {
            (DELEGATION_ZONE, "delegate-pkey", "PKEY"): b"A" * 58 + b"\n",
            (DELEGATION_ZONE, "delegate-edkey", "EDKEY"): b"B" * 58 + b"\n",
            ("delegate-pkey", "leaf", "A"): b"192.0.2.1\n",
            ("delegate-edkey", "leaf", "A"): b"192.0.2.2\n",
        }
        answers = {
            ("delegate-pkey", "PKEY"): b"A" * 58 + b"\n",
            ("delegate-edkey", "EDKEY"): b"B" * 58 + b"\n",
            ("leaf.delegate-pkey", "A"): b"192.0.2.1\n",
            ("leaf.delegate-edkey", "A"): b"192.0.2.2\n",
        }

        def query(_name, authority, label, kind):
            return local_records[authority, label, kind]

        def lookup(_name, authority, label, kind):
            self.assertEqual(authority, delegation.parent_key)
            return answers[label, kind]

        check_delegations(Harness(None, {}), delegation, query, lookup)
        answers["leaf.delegate-edkey", "A"] = answers["leaf.delegate-pkey", "A"]
        with self.assertRaisesRegex(ValueError, "delegate-edkey-answer-exact"):
            check_delegations(Harness(None, {}), delegation, query, lookup)

    def test_delegation_setup_keeps_address_withdrawal_zone_untouched(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = "000G0501040G2081040G2081040G2081040G2081040G2081040G208104"
            pkey = "000G0037FH3QTBCK15Y8BCCNRVWPV17ZC7TSGB1C9ZG2TPGHZVFV1GMG3W"
            edkey = "000G05030C1G60R30C1G60R30C1G60R30C1G60R30C1G60R30C1G60R30C"
            keys = {DELEGATION_ZONE: parent, "delegate-pkey": pkey, "delegate-edkey": edkey}
            created = set()
            stored = []

            def command(name, role, *args):
                if role == "identity-cli" and "-C" in args:
                    created.add(args[args.index("-C") + 1])
                elif role == "identity-cli":
                    zone = args[args.index("-e") + 1]
                    self.assertIn(zone, created)
                    stdout = root / name
                    stdout.write_text(keys[zone] + "\n", encoding="ascii")
                    return SimpleNamespace(stdout=stdout)
                else:
                    self.assertEqual(role, "namestore-cli")
                    record = tuple(args[args.index(flag) + 1] for flag in ("-z", "-n", "-t", "-V"))
                    self.assertIn(record[0], created)
                    stored.append(record)

            delegation = stage_delegations(Harness(None, {}), command)
            self.assertEqual(delegation.parent_key, parent)
            self.assertNotIn(ZONE, created)
            self.assertCountEqual(stored, (
                (DELEGATION_ZONE, "delegate-pkey", "PKEY", pkey),
                (DELEGATION_ZONE, "delegate-edkey", "EDKEY", edkey),
                ("delegate-pkey", "leaf", "A", "192.0.2.91"),
                ("delegate-edkey", "leaf", "A", "192.0.2.92"),
            ))

    def test_withdrawal_requires_authority_on_the_held_row_and_the_original_cache_ack(self):
        trace = PublicationTrace(None)
        phase = trace.delay("inventory", (LABEL[:-1].decode("ascii"),))
        observe = trace._observe_namestore
        request, reply = Direction.REQUEST, Direction.REPLY
        observe(1, request, 441, b"")
        observe(2, request, 445, b"")

        def row(records):
            return frame(443, pack("!IQHHHH", RID, 1, len(LABEL), len(records), 1, len(KEY)), records)

        self.assertIs(observe(2, reply, 443, row(PRIVATE_A)), phase.stale_gate)
        self.assertIs(observe(1, reply, 443, row(TOMBSTONE)), phase.successor_gate)
        self.assertFalse(phase.successor_gate.is_set())

        cache_key = b"x" * 32
        query = sha512(cache_key).digest()
        trace._observe_gns_cache(1, request, 431, pack("!HHI", 72, 431, RID) + query)
        phase.stale_gate.set()
        lookup = frame(437, pack("!IHHHH", RID, len(LABEL), 0, 0, len(KEY)))
        observe(3, request, 437, lookup)
        credit = pack("!HHIQ", 16, 447, RID, 1)
        observe(2, request, 447, credit)
        self.assertFalse(phase.resumed)
        error = frame(438, pack("!IHHHhHH", RID, len(LABEL), 0, 0, -1, 0, len(KEY)))
        with self.assertRaisesRegex(ValueError, "did not confirm withdraw-inventory"):
            observe(3, reply, 438, error)
        empty = frame(438, pack("!IHHHhHH", RID, len(LABEL), 0, 0, 1, 0, len(KEY)))
        observe(3, reply, 438, empty)
        observe(1, request, 447, credit)
        self.assertFalse(phase.resumed)
        observe(2, request, 447, credit)
        self.assertTrue(phase.resumed)

        phase.successor_gate.set()
        block = pack("!II", 128, 65556) + cache_key + bytes(88)
        write = pack("!HHIQ", 16 + len(block), 433, RID, 0) + block
        trace._observe_publisher_cache(4, request, 433, write)
        ack = pack("!HHIi", 12, 434, RID, 1)
        trace._observe_publisher_cache(5, reply, 434, ack)
        self.assertFalse(phase.acknowledged)
        trace._observe_publisher_cache(4, reply, 434, ack)
        self.assertTrue(phase.acknowledged)
        self.assertEqual(1, trace.cache_writes(phase))

    def test_replacement_requires_the_exact_new_records_and_dht_readback(self):
        private = ns.Record(100, ns.RELATIVE | ns.PRIVATE, 1, b"same")
        old = ns.Record(100, ns.RELATIVE, 28, bytes(16))
        new = ns.Record(100, ns.RELATIVE, 28, bytes(15) + b"\x01")
        trace = PublicationTrace(None)
        phase = trace.delay("monitor", (LABEL[:-1].decode("ascii"),),
                            replacement=Replacement(frozenset((private, old)), frozenset((private, new))))
        request, reply = Direction.REQUEST, Direction.REPLY
        observe = trace._observe_namestore
        observe(1, request, ns.MONITOR_START, b"")

        def body(*records):
            return b"".join(pack("!QHHI", row.expiration, len(row.data), row.flags, row.record_type) + row.data
                            for row in records)

        def monitor(*records):
            data = body(*records)
            return frame(443, pack("!IQHHHH", RID, 1, len(LABEL), len(data), len(records), len(KEY)), data)

        self.assertIs(observe(1, reply, ns.RECORD_RESULT, monitor(private, old)), phase.stale_gate)
        self.assertIs(observe(1, reply, ns.RECORD_RESULT, monitor(new, private)), phase.successor_gate)
        phase.stale_gate.set()
        observe(2, request, ns.LOOKUP, frame(437, pack("!IHHHH", RID, len(LABEL), 0, 0, len(KEY))))

        def authoritative(*records):
            data = body(*records)
            return frame(438, pack("!IHHHhHH", RID, len(LABEL), len(data), len(records), 1, 0, len(KEY)), data)

        with self.assertRaisesRegex(ValueError, "did not confirm replace-monitor"):
            observe(2, reply, ns.LOOKUP_RESPONSE, authoritative(private, old))
        observe(2, reply, ns.LOOKUP_RESPONSE, authoritative(private, new))
        observe(1, request, ns.MONITOR_NEXT, b"")
        self.assertTrue(phase.resumed)

        key = b"k" * 32
        query = sha512(key).digest()
        trace._observe_gns_cache(3, request, 431, pack("!HHI", 72, 431, RID) + query)
        phase.successor_gate.set()

        def block(expiry, marker):
            return pack("!II", 128, 65556) + key + bytes(64) + pack("!Q", expiry) + marker * 16

        local, projected = block(101, b"L"), block(100, b"P")
        trace._observe_publisher_cache(4, request, 433, pack("!HHIQ", 144, 433, RID, 0) + local)
        trace._observe_publisher_cache(4, reply, 434, pack("!HHIi", 12, 434, RID, 1))
        publication = pack("!HHIIIQ64s", 216, 142, 11, 1, 5, 100, query) + projected
        with self.assertRaisesRegex(ValueError, "did not follow"):
            trace._observe_dht(5, request, 142, publication)
        lookup = pack("!HHI", 72, 431, RID + 1) + query
        with self.assertRaisesRegex(ValueError, "acknowledged NAMECACHE connection"):
            trace._observe_publisher_cache(7, request, 431, lookup)
        trace._observe_publisher_cache(4, request, 431, lookup)
        cache_reply = pack("!HHIQ", 144, 432, RID + 1, 101)
        trace._observe_publisher_cache(7, reply, 432, cache_reply + local)
        self.assertFalse(phase.cache_readback)
        with self.assertRaisesRegex(ValueError, "exact acknowledged projection"):
            trace._observe_publisher_cache(4, reply, 432, cache_reply + block(101, b"X"))
        trace._observe_publisher_cache(4, reply, 432, cache_reply + local)
        self.assertTrue(phase.cache_readback)
        trace._observe_dht(5, request, 142, publication)
        rid = b"TEST-RID"
        trace._observe_reader_dht(6, request, 143, pack("!HHIII64s8s", 88, 143, 1, 10, 11, query, rid))
        result = pack("!HHIIIII8sQ64s", 232, 145, 11, 0, 1, 0, 0, rid, 100, query)
        with self.assertRaisesRegex(ValueError, "does not match"):
            trace._observe_reader_dht(6, reply, 145, result + block(100, b"X"))
        trace._observe_reader_dht(6, reply, 145, result + projected)
        self.assertTrue(phase.public_result)

    def test_namecache_recovery_requires_fresh_inventory_and_exact_new_readback(self):
        trace = PublicationTrace(None)
        request, reply = Direction.REQUEST, Direction.REPLY
        store = trace._observe_namestore
        cache = trace._observe_publisher_cache
        store(1, request, ns.MONITOR_START, b"")
        store(1, reply, ns.MONITOR_SYNC, b"")
        store(1, request, ns.MONITOR_NEXT, b"")
        store(2, request, ns.ITERATION_START, b"")
        store(2, reply, ns.ITERATION_END, b"")
        private = ns.Record(100, ns.RELATIVE | ns.PRIVATE, 1, bytes(4))
        public = ns.Record(100, ns.RELATIVE, 28, bytes(16))
        recovery = trace.recover_readback(LABEL[:-1].decode("ascii"), (private, public))
        key = b"r" * 32
        query = sha512(key).digest()
        lookup = pack("!HHI", 72, 431, RID + 1) + query
        trace._observe_gns_cache(1, request, 431, lookup)

        def row(rid, *records):
            data = b"".join(pack("!QHHI", record.expiration, len(record.data), record.flags, record.record_type)
                            + record.data for record in records)
            return frame(443, pack("!IQHHHH", rid, 1, len(LABEL), len(data), len(records), len(KEY)), data)

        def block(expiry, marker, derived=key):
            return pack("!II", 128, 65556) + derived + bytes(64) + pack("!Q", expiry) + marker * 16

        def write(connection, payload):
            return cache(connection, request, 433, pack("!HHIQ", 144, 433, RID, 0) + payload)

        def readback(connection, expiry, payload):
            return cache(connection, reply, 432, pack("!HHIQ", 144, 432, RID + 1, expiry) + payload)

        def put(expiry, payload, target=query):
            trace._observe_dht(1, request, 142, pack("!HHIIIQ64s", 216, 142, 11, 1, 5, expiry, target) + payload)

        store(1, reply, ns.RECORD_RESULT, row(RID, private, public))
        original, recovered, projected = block(101, b"L"), block(103, b"R"), block(102, b"P")
        write(3, original)
        ack = pack("!HHIi", 12, 434, RID, 1)
        cache(3, reply, 434, ack)
        cache(3, request, 431, lookup)
        self.assertIsNone(readback(4, 101, original))
        with self.assertRaisesRegex(ValueError, "exact acknowledged projection"):
            readback(3, 101, block(101, b"X"))
        with self.assertRaisesRegex(ValueError, "did not follow"):
            put(102, projected)
        self.assertIs(readback(3, 101, original), RelayAction.DISCONNECT)

        with self.assertRaisesRegex(ValueError, "restarted its monitor"):
            store(4, request, ns.MONITOR_START, b"")
        with self.assertRaisesRegex(ValueError, "fresh projection on a new connection"):
            write(4, recovered)
        iteration = pack("!HHIHH", 12, ns.ITERATION_START, RID, ns.MAINTENANCE, 0)
        store(4, request, ns.ITERATION_START, iteration)
        with self.assertRaisesRegex(ValueError, "different records"):
            store(4, reply, ns.RECORD_RESULT, row(RID, private))
        with self.assertRaisesRegex(ValueError, "original monitor row"):
            store(4, reply, ns.RECORD_RESULT, row(RID + 1, private, public))
        store(4, reply, ns.RECORD_RESULT, row(RID, private, public))
        store(4, reply, ns.ITERATION_END, pack("!HHI", 8, ns.ITERATION_END, RID))
        self.assertTrue(recovery.inventory_ended)
        for connection, stale in ((3, recovered), (4, original)):
            with self.assertRaisesRegex(ValueError, "fresh projection on a new connection"):
                write(connection, stale)

        other_key = b"s" * 32
        write(4, block(99, b"B", other_key))
        put(98, block(98, b"B", other_key), sha512(other_key).digest())
        self.assertIsNone(recovery.public_block)
        write(4, recovered)
        cache(4, reply, 434, ack)
        cache(4, request, 431, lookup)
        with self.assertRaisesRegex(ValueError, "did not follow"):
            put(102, projected)
        self.assertIsNone(readback(4, 103, recovered))
        with self.assertRaisesRegex(ValueError, "did not follow"):
            put(101, block(101, b"S"))
        put(102, projected)
        with self.assertRaisesRegex(ValueError, "did not follow"):
            put(102, projected)
        self.assertEqual(recovery.public_block.expiration, 102)
