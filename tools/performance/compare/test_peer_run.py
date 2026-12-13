import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from loopback_counters import Snapshot
import peer
import peer_workload


class PeerRunTest(unittest.TestCase):
    def record(self, *, bad_family=4, error=None, verification_error=None, cleanup_error=False, transport="tcp",
               heap=False, pairing="homogeneous", bad_pair="rust", trials=1, blocked=False, diagnose=False,
               check_only=False, extra=()):
        attempts = []

        def trial(output, row, deployment, family, _args, _reference, _rust, _driver, valgrind):
            sender, receiver = deployment
            side = sender if pairing == "homogeneous" else f"{sender}_to_{receiver}"
            attempts.append((family, sender, receiver))
            if blocked and side == "c":
                row.update(blocker=peer.MONITOR_BLOCKER, blocked_actors=["sender-peerstore"])
            if family == bad_family and side == bad_pair and error is not None:
                if cleanup_error:
                    row["cleanup_errors"] = ["actor could not be retired"]
                raise error
            row["peers"] = {role: {"peer": f"{output.name}-{role}"} for role in ("sender", "receiver")}
            if heap:
                self.assertEqual(valgrind, Path(sys.executable).resolve())
                totals = dict.fromkeys(peer.dhat.GROUP_METRICS, 4 if side == "c" else 2)
                row["dhat"] = {"totals": totals}

        def summarize(trials, _transport, **_settings):
            if pairing == "homogeneous":
                return {"verified": True}
            return {column: [trial["backends"][column]["path"] for trial in trials] for column in ("c", "rust")}

        inputs = Mock(reference=object(), programs={role: Path(role) for role in (*peer.RUST_TARGETS, "driver")})
        inputs.verify.side_effect = verification_error
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "peer"
            cli = ["--reference", "reference", "--rust-node-build", "node", "--rust-hello-build", "hello",
                   "--c-driver-build", "driver.json",
                   "--output", str(output), "--trials", str(trials), "--transport", transport, "--pairing", pairing]
            if diagnose:
                cli.append("--diagnose")
            if check_only:
                cli.append("--check-rust-uncorked")
            cli.extend(extra)
            if heap:
                cli.extend(["--valgrind", sys.executable])
                inputs.programs["valgrind"] = Path(sys.executable).resolve()
            with patch.object(peer.sys, "platform", "linux"):
                args = peer.arguments(cli)
            with (patch.object(peer, "require_private_network", return_value={}),
                  patch("execution.Inputs.load", return_value=inputs) as load,
                  patch.object(peer, "pair_trial", side_effect=trial),
                  patch.object(peer, "summary", side_effect=summarize),
                  contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())):
                status = peer.run(args)
            self.assertEqual(load.call_args.args[1], f"peer_{transport}")
            self.assertEqual(load.call_args.kwargs["receipts"], {"rust_node": Path("node"), "rust_hello": Path("hello")})
            self.assertIs(load.call_args.kwargs["build_probe"], peer.CORE_DRIVERS[f"peer_{transport}"])
            self.assertEqual(load.call_args.kwargs["driver_build"], Path("driver.json"))
            result = json.loads((output / "result.json").read_text(encoding="utf-8"))
        inputs.verify.assert_called_once_with()
        return status, result, attempts

    def test_blocker_stops_repetition_but_not_other_backends_or_failures(self):
        status, report, attempts = self.record(blocked=True, trials=3)
        self.assertEqual(status, 1)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["blocker"], peer.MONITOR_BLOCKER)
        self.assertEqual(len(attempts), 4)
        self.assertTrue(all("comparison" not in row for row in report["families"].values()))
        _, report, _ = self.record(blocked=True, error=TimeoutError("no ACK"))
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["families"]["ipv4"]["failure"], "TimeoutError: no ACK")

    def test_family_failure_keeps_verified_sibling_and_fails_run(self):
        for family, sibling in ((4, 6), (6, 4)):
            with self.subTest(family=family):
                status, result, attempts = self.record(bad_family=family, error=TimeoutError("listener missed deadline"))
                self.assertEqual(status, 1)
                self.assertEqual(result["status"], "failed")
                self.assertIs(result["inputs_verified"], True)
                self.assertNotIn("failure", result)
                self.assertEqual(attempts, [(v, side, side) for v in (4, 6) for side in ("c", "rust")])
                bad, good = (result["families"][f"ipv{value}"] for value in (family, sibling))
                self.assertEqual(bad["status"], "failed")
                self.assertEqual(bad["failure"], "TimeoutError: listener missed deadline")
                self.assertNotIn("comparison", bad)
                self.assertEqual(set(bad["trials"][0]["backends"]), {"c", "rust"})
                self.assertEqual(good["status"], "passed")
                self.assertEqual(good["comparison"], {"verified": True})

    def test_changed_inputs_do_not_certify_completed_family(self):
        status, result, _ = self.record(error=ValueError("failed TCP observation"),
                                        verification_error=ValueError("reference changed"))
        self.assertEqual(status, 1)
        self.assertEqual(result["families"]["ipv6"]["status"], "passed")
        self.assertNotIn("inputs_verified", result)
        self.assertEqual(result["input_failure"], "ValueError: reference changed")

    def test_interruption_and_failed_cleanup_abort_run(self):
        for error, cleanup in ((InterruptedError("stop"), False), (KeyboardInterrupt(), False),
                               (ValueError("failed TCP observation"), True)):
            with self.subTest(error=type(error).__name__):
                status, result, attempts = self.record(error=error, cleanup_error=cleanup)
                self.assertEqual(status, 1)
                self.assertEqual(result["families"]["ipv6"]["status"], "not-run")
                self.assertEqual(attempts, [(4, "c", "c"), (4, "rust", "rust")])
                self.assertTrue(result["failure"].startswith(type(error).__name__))

    def test_both_families_passing_is_success(self):
        status, result, _ = self.record()
        self.assertEqual(status, 0)
        self.assertEqual(result["status"], "passed")
        self.assertIs(result["inputs_verified"], True)
        self.assertEqual([row["status"] for row in result["families"].values()], ["passed", "passed"])

    def test_udp_result_names_transport_and_excludes_tcp_scope(self):
        status, result, _ = self.record(transport="udp")
        self.assertEqual(status, 0)
        self.assertEqual(result["profile"], "core-traffic-direct-udp")
        self.assertEqual(result["settings"]["transport"], "udp")
        self.assertIs(result["probe_cpu_scope"]["included_in_service_group"], False)
        self.assertNotIn("tcp_retransmitted_segments", result["network_counter_scope"])

    def test_quic_uses_bounded_default_payload_and_datagram_network_scope(self):
        status, result, _ = self.record(transport="quic")
        self.assertEqual(status, 0)
        self.assertEqual(result["profile"], "core-traffic-direct-quic")
        self.assertEqual(result["settings"]["payload_bytes"], 512)
        self.assertNotIn("tcp_retransmitted_segments", result["network_counter_scope"])

    def test_quic_prepares_both_fixtures_before_starting_either_peer(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "trial"
            row = {}
            reference = Mock(executables={}, statistics={"service": Path("statistics")})
            args = SimpleNamespace(transport=peer.Transport.QUIC, diagnose=False, mode=peer.Mode.MIXED)

            def start(*_args, **_kwargs):
                self.assertEqual(tuple(row["tls_fixtures"]), peer.ROLES)
                raise ValueError("node launch failed")

            with (patch.object(peer, "prepare_quic_credentials", return_value={}) as fixture,
                  patch.object(peer, "start_rust", side_effect=start), self.assertRaisesRegex(ValueError, "launch")):
                peer.pair_trial(output, row, ("rust", "c"), 4, args, reference, {}, Path("driver"), None)
            self.assertEqual([call.args[3] for call in fixture.call_args_list], list(peer.ROLES))
            self.assertEqual(row["pending_phase"], "startup")

    def test_diagnostics_exercise_mixed_pairs_without_timing_or_ratios(self):
        status, result, attempts = self.record(diagnose=True, pairing="mixed")
        self.assertEqual(status, 0)
        self.assertTrue(result["diagnostic"])
        self.assertEqual(len(attempts), 8)
        self.assertNotIn("network_counter_scope", result)
        for family in result["families"].values():
            self.assertNotIn("comparison", family)
        status, result, _ = self.record(diagnose=True, error=TimeoutError("warmup"))
        self.assertEqual(status, 1)
        self.assertEqual(result["families"]["ipv4"]["status"], "failed")

    def test_uncorked_check_runs_both_rust_pairs_without_comparison(self):
        for error in (None, TimeoutError("warmup")):
            status, result, attempts = self.record(check_only=True, error=error)
            self.assertEqual(status, int(error is not None))
            self.assertIs(result["check_only"], True)
            self.assertEqual(result["profile"], "peer-tcp-rust-uncorked")
            self.assertEqual(result["settings"]["core_batch"], 1)
            self.assertEqual(attempts, [(4, "rust", "rust"), (6, "rust", "rust")])
            self.assertNotIn("c", result["deployment"])
            for family in result["families"].values():
                self.assertNotIn("comparison", family)
        for extra in (("--cork", "bounded"), ("--offer-rate", "500"), ("--family", "4"), ("--diagnose",)):
            with self.subTest(extra=extra), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.record(check_only=True, extra=extra)

    def test_paced_completion_strategy_is_part_of_the_workload(self):
        for cork, strategy in (("off", "after-acks"), ("bounded", "counted-flush-v1")):
            status, result, _ = self.record(extra=("--cork", cork, "--offer-rate", "500"))
            self.assertEqual(status, 0)
            self.assertEqual(result["settings"]["paced_completion"], strategy)

    def test_heap_comparison_keeps_verified_families_but_excludes_native_ratios(self):
        status, result, _ = self.record(transport="udp", heap=True)
        self.assertEqual(status, 0)
        self.assertEqual(result["profile"], "core-traffic-direct-udp-allocations")
        self.assertNotIn("network_counter_scope", result)
        self.assertNotIn("probe_cpu_scope", result)
        self.assertNotIn("sample_interval", result["settings"])
        for family in result["families"].values():
            self.assertEqual(list(family["comparison"]), ["allocations"])
            self.assertEqual(family["comparison"]["allocations"]["allocation_count"]["median_rust_over_c"], .5)

    def test_mixed_keeps_sender_and_dialer_fixed_with_exact_receiver_columns(self):
        for transport in peer.Transport:
            with self.subTest(transport=transport):
                status, result, attempts = self.record(transport=transport, pairing="mixed")
                combinations = [(sender, receiver) for sender in ("c", "rust") for receiver in ("c", "rust")]
                self.assertEqual(status, 0)
                self.assertEqual(result["profile"], f"core-traffic-direct-{transport}-mixed")
                self.assertEqual(result["comparison_basis"], "receiver-implementation")
                self.assertEqual(result["pairings"], {f"{sender}_to_{receiver}": {
                    "sender": sender, "receiver": receiver, "dialer": "sender",
                } for sender, receiver in combinations})
                self.assertEqual(attempts, [(family, *pair) for family in (4, 6) for pair in combinations])
                for family in (4, 6):
                    row = result["families"][f"ipv{family}"]
                    for sender, section in (("c", "c_sender"), ("rust", "rust_sender")):
                        self.assertEqual(row["comparison"][section], {
                            receiver: [f"ipv{family}-1-{sender}_to_{receiver}"] for receiver in ("c", "rust")
                        })

    def test_clean_failure_retains_other_pairings_and_stops_further_trials_only_for_that_family(self):
        status, result, attempts = self.record(transport="quic", pairing="mixed", bad_pair="c_to_c",
                                               error=TimeoutError("C acceptor reported no CORE link"), trials=2)
        self.assertEqual(status, 1)
        self.assertEqual(attempts, [(family, *peer.MIXED_DEPLOYMENTS[pair])
                                    for family, trial_count in ((4, 1), (6, 2))
                                    for index in range(trial_count)
                                    for pair in peer.deployment_order(index, mixed=True)])
        bad, good = (result["families"][f"ipv{family}"] for family in (4, 6))
        self.assertEqual(bad["status"], "failed")
        self.assertNotIn("comparison", bad)
        rows = bad["trials"][0]["backends"]
        self.assertEqual(rows["c_to_c"]["failure"], bad["failure"])
        self.assertIn("peers", rows["rust_to_rust"])
        self.assertEqual(good["status"], "passed")
        self.assertEqual(len(good["trials"]), 2)

    def test_mixed_orders_reverse_and_balance_topology_positions(self):
        orders = [peer.deployment_order(index, mixed=True) for index in range(4)]
        self.assertEqual(orders[0], orders[1][::-1])
        self.assertEqual(orders[2], orders[3][::-1])
        for place in zip(*orders, strict=True):
            self.assertEqual(set(place), {"c_to_c", "c_to_rust", "rust_to_c", "rust_to_rust"})

    def test_corking_is_opt_in_and_bounded_by_window_and_transport(self):
        base = ["--reference", "ref", "--rust-node-build", "node", "--rust-hello-build", "hello", "--output", "out"]
        self.assertEqual(peer.arguments(base).batch, 1)
        for transport, payload, window, batch in (("tcp", 8192, 16, 4), ("tcp", 64, 1, 1), ("tcp", 512, 3, 3),
                                                   ("udp", 512, 8, 2), ("udp", 513, 8, 1), ("quic", 512, 8, 1)):
            with self.subTest(transport=transport, payload=payload, window=window):
                args = peer.arguments([*base, "--transport", transport, "--payload-bytes", str(payload),
                                       "--window", str(window), "--cork", "bounded"])
                self.assertEqual(args.batch, batch)

    def test_paced_arguments_protect_shared_comparison_contract(self):
        base = ["--reference", "ref", "--rust-node-build", "node", "--rust-hello-build", "hello", "--output", "out"]
        for transport in peer.Transport:
            with self.subTest(transport=transport):
                args = peer.arguments([*base, "--transport", str(transport), "--offer-rate", "1200"])
                self.assertEqual(args.pace, peer.PacedLoad(1200, 100, 2000))
        for flags in (["--offer-rate", "20"], ["--offer-rate", "1200", "--valgrind", "/tool"],
                      ["--offer-rate", "1200", "--transport", "udp", "--payload-bytes", "1025"],
                      ["--transport", "quic", "--payload-bytes", "513"],
                      ["--offer-rate", "10001"], ["--ack-deadline-ms", "100"], ["--drain-timeout-ms", "200"],
                      ["--pairing", "mixed", "--offer-rate", "1200"], ["--pairing", "mixed", "--valgrind", "/tool"]):
            with (self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()),
                  patch.object(peer.sys, "platform", "linux"), self.assertRaises(SystemExit)):
                peer.arguments([*base, *flags])


class PeerConnectionPhaseTest(unittest.TestCase):
    def test_probe_watchdog_covers_all_bounded_phases(self):
        self.assertEqual(peer.ProbeBudget.for_timeout(300), peer.ProbeBudget(30, 90, 300))
        self.assertEqual(peer.ProbeBudget.for_timeout(300).watchdog, 420)
        self.assertEqual(peer.ProbeBudget.for_timeout(5).watchdog, 15)

    def exercise(self, transport, *, changed=False, profile_heap=False, paced_completed=None, observation=None,
                 echo=b"ECHOED 12 receiver_cpu_ns=19\n"):
        tcp = transport is peer.Transport.TCP
        clock = 0
        phase = None
        samples = []
        counters = iter((Snapshot(10, 1, 0), Snapshot(210, 3, 1),
                         Snapshot(300, 4, 1), Snapshot(1_260, 20, 3)))

        def sample(**options):
            nonlocal clock
            self.assertEqual(options, {"tcp": tcp})
            samples.append(phase)
            clock += 500
            return next(counters)

        def begin(name):
            nonlocal clock, phase
            phase = name
            clock += 1_000

        def end(*, endpoint_pss=False):
            nonlocal clock, phase
            result = {"phase": phase, "endpoint_pss": endpoint_pss}
            phase = None
            clock += 1_000
            return result

        def send(gate, message):
            nonlocal clock
            if profile_heap:
                self.assertEqual(samples, [])
                return
            if (gate, message) == (1, b"S"):
                self.assertEqual(phase, "connection")
                self.assertEqual(samples, ["connection"])
                clock += 10
            elif message == b"W":
                self.assertIsNone(phase)
                self.assertEqual(samples, ["connection", "connection"])
                clock += 200
            elif message == b"M":
                self.assertEqual(samples, ["connection", "connection", "traffic"])

        def observe(expected, _deadline):
            nonlocal clock
            if profile_heap:
                return
            if expected.startswith(b"CONNECTED "):
                self.assertEqual(phase, "connection")
                clock += 20

        def receive_echo(_deadline, *, size):
            self.assertGreaterEqual(size, len(echo))
            if not profile_heap:
                self.assertEqual(samples, ["connection", "connection", "traffic", "traffic"])
                self.assertIsNone(phase)
            return echo

        pair = [Mock(root=Path(role), env={}, transport=transport, family=4, address=("127.0.0.1", port),
                     listener={"process": Mock(poll=Mock(return_value=None))})
                for role, port in zip(peer.ROLES, (1000, 2000), strict=True)]
        peers = [(name, Path(name)) for name in ("source", "destination")]
        sender, receiver = (Mock(exact=Mock(side_effect=observe)) for _ in pair)
        sender.read.return_value = b"accepted result"
        receiver.read.side_effect = receive_echo
        sampler = Mock(begin=Mock(side_effect=begin), end=Mock(side_effect=end))
        paced = paced_completed is not None
        options = SimpleNamespace(timeout=1, warmup=2, operations=10, window=1, payload_bytes=64,
                                  pace=peer.PacedLoad(100, 10, 20) if paced else None)
        harness = Mock()
        bindings = {role: {"pid": port, "inode": port + 1, "address": f"127.0.0.1:{port}"}
                    for role, port in zip(peer.ROLES, (1000, 2000), strict=True)}
        row = {} if observation is None else observation
        if not tcp:
            row["udp_bindings_at_ready"] = bindings
        after = bindings if not changed else bindings | {"sender": {"inode": 1234}}
        with (patch.object(peer_workload, "open_gate", side_effect=(1, 2)),
              patch.object(peer_workload, "Transcript", side_effect=(sender, receiver)),
              patch.object(peer_workload, "bounded_output", return_value=b"HELLO imported."),
              patch.object(peer_workload, "release_gate", side_effect=send),
              patch.object(peer_workload, "owned_inodes"), patch.object(peer_workload, "read_tcp"),
              patch.object(peer_workload, "directed_circuit", return_value="direct circuit"),
              patch.object(peer_workload, "observe_udp", side_effect=(bindings, after)),
              patch.object(peer_workload.loopback_counters, "snapshot", side_effect=sample),
              patch.object(peer_workload, "result", return_value={"operations": paced_completed if paced else 10,
                                                                 "payload_bytes": 64, "driver_cpu_ns": 42}),
              patch.object(peer_workload.time, "monotonic_ns", side_effect=lambda: clock)):
            peer_workload.exercise(harness, pair, peers, Path("driver"), {}, options,
                                   None if profile_heap else sampler, row)
            if profile_heap:
                sampler.begin.assert_not_called()
                sampler.end.assert_not_called()
                self.assertEqual(samples, [])
                receiver.read.assert_called_once()
            if paced:
                self.assertEqual([call.args[1][-3:] for call in harness.start.call_args_list],
                                 [["100", "10", "20"], ["100", "10", "20"]])
        return row

    def test_tcp_connection_time_excludes_group_sweeps_and_warmup(self):
        row = self.exercise(peer.Transport.TCP)
        self.assertNotIn("pending_phase", row)
        self.assertEqual(row["connect_to_core_ns"], 50)
        self.assertEqual(row["connection_resources"], {"phase": "connection", "endpoint_pss": False})
        self.assertEqual(row["traffic_resources"], {"phase": "traffic", "endpoint_pss": True})
        self.assertEqual(row["traffic"], {"operations": 10, "payload_bytes": 64,
                                          "sender_cpu_ns": 42, "receiver_cpu_ns": 19})
        self.assertEqual(row["connection_network"], {
            "loopback_tx_bytes": 200, "loopback_tx_packets": 2, "tcp_retransmitted_segments": 1,
        })
        self.assertEqual(row["traffic_network"], {
            "loopback_tx_bytes": 960, "loopback_tx_packets": 16, "tcp_retransmitted_segments": 2,
            "overhead_bytes_per_payload_byte": 0.5,
        })

    def test_datagrams_report_original_bindings_and_only_shared_counters(self):
        for transport in (peer.Transport.UDP, peer.Transport.QUIC):
            with self.subTest(transport=transport):
                row = self.exercise(transport)
                self.assertEqual(row["udp_bindings"], row["udp_bindings_at_ready"])
                self.assertNotIn("circuit", row)
                self.assertEqual(row["traffic_network"], {
                    "loopback_tx_bytes": 960, "loopback_tx_packets": 16, "overhead_bytes_per_payload_byte": 0.5,
                })
                with self.assertRaisesRegex(ValueError, "owned loopback UDP bindings changed"):
                    self.exercise(transport, changed=True)

    def test_heap_profile_still_verifies_traffic_and_socket_without_sampling(self):
        row = self.exercise(peer.Transport.TCP, profile_heap=True)
        self.assertEqual(row, {"circuit": "direct circuit", "verified_traffic": {"operations": 10, "payload_bytes": 64}})

    def test_incomplete_receiver_receipt_cannot_qualify_trial(self):
        for echo in (b"ECHOED 11 receiver_cpu_ns=19\n", b"ECHOED 12\n",
                     b"ECHOED 12 receiver_cpu_ns=18446744073709551616\n"):
            row = {}
            with self.subTest(echo=echo), self.assertRaisesRegex(ValueError, "CORE receiver did not report"):
                self.exercise(peer.Transport.TCP, echo=echo, observation=row)
            self.assertEqual(row["pending_phase"], "receiver-receipt")

    def test_paced_receiver_validates_completed_not_offered_and_zero_retains_resources(self):
        for transport in peer.Transport:
            with self.subTest(transport=transport):
                row = self.exercise(transport, paced_completed=0, echo=b"ECHOED 2 receiver_cpu_ns=19\n")
                self.assertEqual(row["traffic"]["operations"], 0)
                self.assertEqual(row["traffic_network"]["loopback_tx_bytes"], 960)
                self.assertIsNone(row["traffic_network"]["overhead_bytes_per_payload_byte"])
                self.assertEqual(row["traffic_resources"]["phase"], "traffic")
                with self.assertRaisesRegex(ValueError, "CORE receiver did not report"):
                    self.exercise(transport, paced_completed=0)


if __name__ == "__main__":
    unittest.main()
