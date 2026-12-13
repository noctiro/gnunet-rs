"""Check the step summary against representative paired and incomplete results."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from peer_pairings import RECEIVER_COMPARISON
from summary import main, render


def metric(c, rust, ratio):
    return {"c_median": c, "rust_median": rust, "median_rust_over_c": ratio}


def matched(c=1, rust=2, ratio=2):
    return metric(c, rust, ratio) | {"matched_trials": 3, "total_trials": 3, "ratio_trials": 3 if ratio else 0}


def idle_and_stop():
    return {
        "readiness_resources": {"rss_current_bytes": matched(), "cpu_total_seconds": matched()},
        "idle_resources": {"rss_current_bytes": matched()},
        "postload_idle_resources": {"rss_current_bytes": matched()},
        "graceful_stop_ns": matched(),
    }


def ipc_comparison(concurrency, *, cpu=None):
    def load():
        return {"operations_per_second": matched(), "p95_ns": matched(),
                "resources": {"cpu_total_seconds": matched() if cpu is None else cpu,
                              "rss_sampled_peak_bytes": matched()}}

    return idle_and_stop() | {"startup_to_checked_operation_ns": matched(),
                              "load": {"1": load(), str(concurrency): load()}}


def peer_startup():
    return {"deployment_to_ready_ns": {"sender": matched(), "receiver": matched()},
            "connect_to_core_ns": matched()}


def peer_comparison():
    return idle_and_stop() | peer_startup() | {
        "traffic": dict.fromkeys(("verified_payload_bytes_per_second", "sender_cpu_ns", "receiver_cpu_ns", "p95_ns"),
                                 matched()),
        "traffic_resources": {"cpu_total_seconds": matched(), "rss_sampled_peak_bytes": matched()},
    }


def peer_report(comparison, *, transport="tcp", family="4", suffix="", **settings):
    sides = ("c", "rust")
    backends = [f"{sender}_to_{receiver}" for sender in sides for receiver in sides] if suffix == "-mixed" else sides
    report = {"profile": f"core-traffic-direct-{transport}{suffix}", "host": {"system": "Linux"},
              "deployment": {side: {} for side in sides}, "families": {},
              "settings": {"transport": transport, "family": family, "trials": 3, "window": 16,
                           "payload_bytes": 1024, "core_batch": 1, **settings}}
    if suffix == "-mixed":
        report["comparison_basis"] = RECEIVER_COMPARISON
    for version, host in (("4", "127.0.0.1"), ("6", "[::1]")):
        if family not in (version, "both"):
            continue
        row = {"cleanup_errors": []}
        if transport == "tcp":
            row["circuit"] = {"source": f"{host}:1111", "destination": f"{host}:2222"}
        else:
            row["udp_bindings"] = {role: {"address": f"{host}:1111"} for role in ("sender", "receiver")}
        trials = [{"backends": {key: deepcopy(row) for key in backends}} for _ in range(3)]
        report["families"][f"ipv{version}"] = {"status": "passed", "comparison": comparison, "trials": trials}
    return report


def summarize(flag, *outputs):
    stdout = StringIO()
    with redirect_stdout(stdout):
        code = main([flag, *map(str, outputs)])
    return code, stdout.getvalue()


def result(directory, name, *, verified=True, **fields):
    output = directory / name / "result.json"
    output.parent.mkdir()
    report = {"schema": 1, "status": "passed", "profile": name}
    if verified is not None:
        report["inputs_verified"] = verified
    output.write_text(json.dumps(report | fields), encoding="utf-8")
    return output


class SummaryTests(unittest.TestCase):
    def test_ecc_needs_throughput_alongside_cli_time_cpu_and_memory(self):
        options = {"host": {"system": "Darwin"}, "profile_id": "ecc", "settings": {"keys": 1024}}
        comparison = {key: matched() for key in ("wall_seconds_median", "cpu_seconds_mean", "peak_resident_bytes_max")}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            incomplete = result(root, "incomplete", comparison=comparison, **options)
            code, output = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("verified_public_keys_per_second", output)
            complete = result(root, "complete", comparison=comparison | {"verified_public_keys_per_second": matched()},
                              **options)
            code, output = summarize("--require-primary-metrics", complete)
            self.assertEqual(code, 0, output)
            self.assertIn("Verified public key derivation rate (keys/s)", output)

    def test_churn_requires_signed_deltas_and_platform_native_checkpoints_in_every_round(self):
        mib = 1 << 20
        for system, metric_name in (("Linux", "pss_current_bytes"), ("Darwin", "physical_footprint_current_bytes"),
                                    ("FreeBSD", "rss_current_bytes")):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as directory:
                comparison = ipc_comparison(4)
                memory = {key: matched(8 * mib, 12 * mib) for key in ("rss_current_bytes", metric_name)}
                changes = {key: matched(-mib, 2 * mib, None) for key in memory}
                comparison["retention_baseline"] = memory
                comparison["retention_rounds"] = {
                    index: comparison["load"]["4"] | {"idle_after_round": dict(memory), "idle_memory_change": changes}
                    for index in ("1", "2")
                }
                settings = {"concurrency": 4, "retention_rounds": 2}
                report = result(Path(directory), "statistics-churn-unix", host={"system": system}, settings=settings,
                                comparison=comparison)
                code, output = summarize("--require-primary-metrics", report)
                self.assertEqual(code, 0, output)
                self.assertIn("Churn round 2 · Idle change from baseline", output)
                self.assertIn("| -1 | 2 | — | 3/3 | — |", output)
                comparison["retention_rounds"]["2"]["idle_after_round"].pop(metric_name)
                payload = json.loads(report.read_text()) | {"comparison": comparison}
                report.write_text(json.dumps(payload))
                code, output = summarize("--require-primary-metrics", report)
                self.assertEqual(code, 1, output)
                self.assertIn(f"retention_rounds.2.idle_after_round.{metric_name}", output)

                # A churn report with only the ordinary IPC results is incomplete.
                payload["settings"].pop("retention_rounds")
                payload["comparison"].pop("retention_baseline")
                payload["comparison"].pop("retention_rounds")
                report.write_text(json.dumps(payload))
                code, output = summarize("--require-primary-metrics", report)
                self.assertEqual(code, 1, output)
                self.assertIn("Missing primary measurement scope", output)

    def test_strict_ipc_requires_resources_for_each_configured_load(self):
        comparison = ipc_comparison(8, cpu=matched(0, 0, None))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            options = {"host": {"system": "Linux"}, "settings": {"concurrency": 8}}
            valid = result(root, "valid", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", valid)
            self.assertEqual(code, 0)
            self.assertIn("CPU time (ms) | 0 | 0 | — | 3/3 | 0/3", text)
            comparison["load"]["8"]["resources"]["rss_sampled_peak_bytes"] = (
                matched(None, None, None) | {"matched_trials": 0})
            incomplete = result(root, "incomplete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("load.8.resources.rss_sampled_peak_bytes", text)
            self.assertEqual(summarize("--require-results", incomplete)[0], 0)

    def test_strict_ipc_requires_startup_latency(self):
        comparison = ipc_comparison(4)
        del comparison["startup_to_checked_operation_ns"]
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "ipc", host={"system": "Linux"}, settings={"concurrency": 4},
                            comparison=comparison)
            code, text = summarize("--require-primary-metrics", output)
        self.assertEqual(code, 1)
        self.assertIn("Missing matched primary metrics: startup_to_checked_operation_ns", text)

    def test_windowed_dht_writes_require_explicit_payload_rate(self):
        comparison = ipc_comparison(16) | {"startup_to_listeners_ns": matched(), "startup_to_ready_ns": matched()}
        settings = {"window": 16, "payload_bytes": 32, "load_rate_metric": "verified_payload_bytes_per_second"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            options = {"host": {"system": "Linux"}, "settings": settings}
            for load in comparison["load"].values():
                load[settings["load_rate_metric"]] = matched()
            valid = result(root, "valid", comparison=comparison, **options)
            self.assertEqual(summarize("--require-primary-metrics", valid)[0], 0)
            del comparison["load"]["16"][settings["load_rate_metric"]]
            incomplete = result(root, "incomplete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("load.16.verified_payload_bytes_per_second", text)

    def test_pils_counts_verified_signatures_rather_than_payload_bytes(self):
        from types import SimpleNamespace

        from run import PROFILES

        report = {"settings": {"concurrency": 4}, "host": {"system": "FreeBSD"}}
        PROFILES["pils"].prepare_workload(SimpleNamespace(report=report))
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "pils-unix", comparison=ipc_comparison(4), **report)
            self.assertEqual(summarize("--require-primary-metrics", output)[0], 0)

    def test_strict_arm_requires_lifecycle_manager_and_client_metrics(self):
        comparison = idle_and_stop() | {key: matched() for key in (
            "startup_to_checked_operation_ns", "activation_to_checked_operation_ns",
            "child_stop_ns", "child_restart_to_checked_operation_ns",
        )}
        for phase in ("activation_resources", "child_stop_resources", "child_restart_resources"):
            comparison[phase] = {key: matched() for key in ("cpu_total_seconds", "rss_sampled_peak_bytes")}
        comparison["cli"] = {side: {key: matched() for key in (
            "wall_seconds_median", "cpu_seconds_mean", "peak_resident_bytes_max",
        )} for side in ("on_c_service", "on_rust_service")}
        options = {"profile": "arm-lifecycle", "schema": 2, "host": {"system": "Linux"},
                   "participants": {"hyperfine": {}}, "settings": {"trials": 3}, "comparison": comparison}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            complete = result(root, "complete", **options)
            code, text = summarize("--require-primary-metrics", complete)
            self.assertEqual(code, 0)
            self.assertIn("Managed service restart to first verified operation (ms)", text)
            self.assertIn("Managed service stop · Sampled peak RSS (MiB)", text)
            self.assertIn("CLI · On C service · Wall time", text)
            self.assertIn("CLI · On Rust service · Wall time", text)
            self.assertIn("ARM resource phases sample the manager process.", text)
            self.assertNotIn("Group RSS sums resident pages across processes", text)

            for index, path in enumerate((
                ("activation_to_checked_operation_ns",), ("child_stop_ns",),
                ("child_restart_to_checked_operation_ns",),
                ("readiness_resources", "cpu_total_seconds"),
                ("child_stop_resources", "rss_sampled_peak_bytes"),
                ("child_restart_resources", "cpu_total_seconds"),
                ("cli", "on_c_service", "cpu_seconds_mean"),
                ("cli", "on_rust_service", "peak_resident_bytes_max"),
            )):
                with self.subTest(path=path):
                    parent = comparison
                    for part in path[:-1]:
                        parent = parent[part]
                    sample = parent.pop(path[-1])
                    missing = result(root, f"missing-{index}", **options)
                    code, text = summarize("--require-primary-metrics", missing)
                    self.assertEqual(code, 1)
                    self.assertIn(f"Missing matched primary metrics: {'.'.join(path)}", text)
                    parent[path[-1]] = sample

    def test_strict_arm_on_demand_requires_persisted_reply_and_manager_measurements(self):
        comparison = idle_and_stop() | {key: matched() for key in (
            "startup_to_checked_operation_ns", "first_activation_to_checked_operation_ns",
            "restart_startup_to_checked_operation_ns", "restart_activation_to_checked_operation_ns",
            "restart_graceful_stop_ns",
        )}
        for phase in ("first_activation_resources", "restart_activation_resources"):
            comparison[phase] = {key: matched() for key in ("cpu_total_seconds", "rss_sampled_peak_bytes")}
        options = {"profile": "arm-on-demand", "schema": 2, "host": {"system": "Linux"},
                   "settings": {"trials": 3}, "comparison": comparison}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code, text = summarize("--require-primary-metrics", result(root, "complete", **options))
            self.assertEqual(code, 0)
            self.assertIn("First request after manager restart to verified persisted reply (ms)", text)
            self.assertIn("First request · Sampled peak RSS (MiB)", text)
            del comparison["restart_activation_resources"]["rss_sampled_peak_bytes"]
            code, text = summarize("--require-primary-metrics", result(root, "incomplete", **options))
            self.assertEqual(code, 1)
            self.assertIn("Missing matched primary metrics: restart_activation_resources.rss_sampled_peak_bytes", text)

    def test_strict_core_requires_payload_throughput_and_primary_daemon_resources(self):
        comparison = ipc_comparison(4)
        rate = "verified_payload_bytes_per_second"
        for load in comparison["load"].values():
            load[rate] = matched()
            load["primary_actor_resources"] = load["resources"].copy()
        options = {"host": {"system": "Linux"}, "settings": {
            "concurrency": 4, "payload_bytes": 32_768, "load_rate_metric": rate, "primary_actor": "core-local",
        }}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = result(root, "valid", comparison=comparison, **options)
            self.assertEqual(summarize("--require-primary-metrics", valid)[0], 0)
            del comparison["load"]["4"][rate]
            del comparison["load"]["1"]["primary_actor_resources"]["rss_sampled_peak_bytes"]
            incomplete = result(root, "incomplete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("load.4.verified_payload_bytes_per_second", text)
            self.assertIn("load.1.primary_actor_resources.rss_sampled_peak_bytes", text)

    def test_strict_datastore_validates_the_declared_record_rate(self):
        rate = "verified_record_bytes_per_second"
        comparison = ipc_comparison(4)
        for load in comparison["load"].values():
            load[rate] = matched()
        options = {"host": {"system": "Linux"}, "comparison": comparison}
        settings = {"concurrency": 4, "payload_bytes": 4096}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = result(root, "valid", settings=settings | {"load_rate_metric": rate}, **options)
            legacy = result(root, "legacy", settings=settings | {"payload_rate_metric": rate}, **options)
            self.assertEqual(summarize("--require-primary-metrics", valid)[0], 0)
            self.assertEqual(summarize("--require-primary-metrics", legacy)[0], 0)
            for index, invalid in enumerate(({}, {"load_rate_metric": []}, {"load_rate_metric": "p95_ns"},
                                             {"load_rate_metric": None},
                                             {"load_rate_metric": rate, "payload_bytes": False},
                                             {"load_rate_metric": rate,
                                              "payload_rate_metric": "verified_payload_bytes_per_second"})):
                with self.subTest(settings=invalid):
                    report = result(root, f"invalid-{index}", settings=settings | invalid, **options)
                    code, text = summarize("--require-primary-metrics", report)
                    self.assertEqual(code, 1)
                    self.assertIn("Missing primary measurement scope", text)
            for count in (1, 4):
                with self.subTest(count=count):
                    load = comparison["load"][str(count)]
                    sample = load.pop(rate)
                    missing = result(root, f"missing-{count}", settings=settings | {"load_rate_metric": rate}, **options)
                    code, text = summarize("--require-primary-metrics", missing)
                    self.assertEqual(code, 1)
                    self.assertIn(f"Missing matched primary metrics: load.{count}.{rate}", text)
                    load[rate] = sample

    def test_strict_watch_fanout_requires_verified_notification_rates_at_both_loads(self):
        concurrency = 8
        comparison = ipc_comparison(concurrency)
        rate = "verified_notifications_per_second"
        settings = {"concurrency": concurrency, "watchers_per_update": 4, "load_rate_metric": rate}
        options = {"host": {"system": "Linux"}, "settings": settings, "comparison": comparison}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for count in (1, concurrency):
                comparison["load"][str(count)][rate] = matched(100, 200, 2)
            valid = result(root, "valid", **options)
            code, text = summarize("--require-primary-metrics", valid)
            self.assertEqual(code, 0)
            for count in (1, concurrency):
                row = (f"Load ({count} in flight) · Verified notification rate (notifications/s)"
                       " | 100 | 200 | 2× | 3/3 | 3/3")
                self.assertIn(row, text)

            legacy = result(root, "legacy", **(options | {"settings": {"concurrency": concurrency,
                                                                       "watchers_per_update": 4}}))
            self.assertEqual(summarize("--require-primary-metrics", legacy)[0], 0)

            for count in (1, concurrency):
                with self.subTest(count=count):
                    load = comparison["load"][str(count)]
                    sample = load.pop(rate)
                    missing = result(root, f"missing-{count}", **options)
                    code, text = summarize("--require-primary-metrics", missing)
                    self.assertEqual(code, 1)
                    self.assertIn(f"Missing matched primary metrics: load.{count}.{rate}", text)
                    load[rate] = sample

            for index, invalid in enumerate((True, 0, -1, 2.0, "4", None)):
                with self.subTest(watchers=invalid):
                    invalid_options = options | {"settings": settings | {"watchers_per_update": invalid}}
                    report = result(root, f"invalid-{index}", **invalid_options)
                    code, text = summarize("--require-primary-metrics", report)
                    self.assertEqual(code, 1)
                    self.assertIn("Missing primary measurement scope", text)

    def test_strict_ipc_requires_readiness_cpu_without_a_minimum_duration(self):
        comparison = ipc_comparison(4)
        comparison["readiness_resources"]["cpu_total_seconds"] = matched(.01, 0, None)
        options = {"host": {"system": "Linux"}, "settings": {"concurrency": 4}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = result(root, "valid", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", valid)
            self.assertEqual(code, 0)
            self.assertIn("At readiness · CPU time (ms) | 10 | 0 | — | 3/3 | 0/3", text)
            self.assertIn("Readiness CPU accumulates", text)

            del comparison["readiness_resources"]["cpu_total_seconds"]
            missing = result(root, "incomplete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", missing)
            self.assertEqual(code, 1)
            self.assertIn("readiness_resources.cpu_total_seconds", text)

    def test_strict_retained_records_requires_restart_to_verified_read(self):
        comparison = ipc_comparison(4) | {
            "sqlite_footprint": {
                phase: {"sqlite_logical_bytes": matched(8 << 20, 9 << 20, 1.125),
                        "sqlite_allocated_bytes": matched(8 << 20, 10 << 20, 1.25)}
                for phase in ("seeded_stop", "final_stop")
            },
        }
        options = {"host": {"system": "Linux"}, "settings": {"concurrency": 4, "retained_records": 2048}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = result(root, "missing", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", missing)
            self.assertEqual(code, 1)
            self.assertIn("Missing matched primary metrics: restart_to_checked_operation_ns", text)

            comparison["restart_to_checked_operation_ns"] = matched(1_000_000, 2_000_000, 2)
            valid = result(root, "valid", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", valid)
            self.assertEqual(code, 0)
            self.assertIn("Restart to first verified persisted read (ms) | 1 | 2 | 2× | 3/3", text)
            self.assertIn("For retained DATASTORE, this is the reopened deployment.", text)
            self.assertIn("After seed and stop · SQLite logical file bytes (MiB) | 8 | 9", text)
            self.assertIn("After load and stop · SQLite allocated filesystem bytes (MiB) | 8 | 10", text)

            del comparison["sqlite_footprint"]["final_stop"]["sqlite_allocated_bytes"]
            incomplete = result(root, "incomplete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("Missing matched primary metrics: sqlite_footprint.final_stop.sqlite_allocated_bytes", text)
            self.assertEqual(summarize("--require-results", incomplete)[0], 0)

    def test_strict_requires_primary_metrics_in_every_planned_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            options = {"host": {"system": "FreeBSD"}, "settings": {"trials": 3}}
            comparison = {key: matched() for key in
                          ("wall_seconds_median", "cpu_seconds_mean", "peak_resident_bytes_max")}
            for name, counts in (("partial", {"matched_trials": 2}),
                                 ("short", {"matched_trials": 2, "total_trials": 2, "ratio_trials": 2})):
                comparison["peak_resident_bytes_max"] = matched() | counts
                output = result(root, name, comparison=comparison, **options)
                code, text = summarize("--require-primary-metrics", output)
                self.assertEqual(code, 1)
                self.assertIn("Missing matched primary metrics: peak_resident_bytes_max", text)
                self.assertIn("Maximum command peak RSS", text)

    def test_only_explicit_freebsd_zero_peaks_can_account_for_unmatched_trials(self):
        comparison = {key: matched() for key in ("wall_seconds_median", "cpu_seconds_mean")}
        comparison["peak_resident_bytes_max"] = matched(None, None, None) | {
            "matched_trials": 0, "freebsd_zero_rss_trials": 3}
        with tempfile.TemporaryDirectory() as tmp:
            for system, expected in (("FreeBSD", 0), ("Linux", 1), ("Darwin", 1)):
                output = result(Path(tmp), system, host={"system": system}, comparison=comparison)
                code, text = summarize("--require-primary-metrics", output)
                self.assertEqual(code, expected)
                self.assertIn("Maximum command peak RSS (MiB) | — | — | — | 0/3", text)

    def test_strict_hyperfine_requires_rss_only_on_supported_hosts(self):
        comparison = {"wall_seconds_median": matched(), "cpu_seconds_mean": matched()}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            darwin = result(root, "mac-command", host={"system": "Darwin"}, comparison=comparison)
            windows = result(root, "windows-command", host={"system": "Windows"}, comparison=comparison)
            self.assertEqual(summarize("--require-primary-metrics", windows)[0], 0)
            code, text = summarize("--require-primary-metrics", darwin)
            self.assertEqual(code, 1)
            self.assertIn("Missing matched primary metrics: peak_resident_bytes_max", text)

    def test_missing_host_cannot_skip_the_native_rss_gate(self):
        comparison = {"wall_seconds_median": matched(), "cpu_seconds_mean": matched()}
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "unknown-host", comparison=comparison)
            code, text = summarize("--require-primary-metrics", output)
        self.assertEqual(code, 1)
        self.assertIn("Unknown measurement host", text)

    def test_strict_hyperfine_requires_verified_throughput_for_counted_work(self):
        for field, rate in (("bytes", "verified_payload_bytes_per_second"), ("files", "files_per_second")):
            comparison = {metric: matched() for metric in
                          ("wall_seconds_median", "cpu_seconds_mean", "peak_resident_bytes_max", rate)}
            options = {"settings": {field: 4}, "comparison": comparison, "host": {"system": "Darwin"}}
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                valid = result(root, field, **options)
                self.assertEqual(summarize("--require-primary-metrics", valid)[0], 0)
                del comparison[rate]
                missing = result(root, "missing", **options)
                code, text = summarize("--require-primary-metrics", missing)
                self.assertEqual(code, 1)
                self.assertIn(f"Missing matched primary metrics: {rate}", text)

    def test_strict_gns_cli_requires_all_record_types_on_both_services(self):
        command = {key: matched() for key in
                   ("wall_seconds_median", "cpu_seconds_mean", "peak_resident_bytes_max")}
        comparison = ipc_comparison(4) | {
            "cli": {side: {"A": command.copy(), "AAAA": command.copy()}
                    for side in ("on_c_service", "on_rust_service")},
        }
        load = comparison.pop("load")
        comparison["working_sets"] = {"hot": {"load": load}, "full": {"load": load}}
        options = {"host": {"system": "Linux"}, "settings": {"concurrency": 4, "cli_record_types": ["A", "AAAA"]},
                   "authority": {"working_sets": {"hot": 2, "full": 64}}, "participants": {"hyperfine": {}}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = result(root, "complete", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", valid)
            self.assertEqual(code, 0)
            self.assertIn("CLI · On Rust service · AAAA · Wall time", text)

            del comparison["cli"]["on_rust_service"]["AAAA"]["peak_resident_bytes_max"]
            missing = result(root, "missing", comparison=comparison, **options)
            code, text = summarize("--require-primary-metrics", missing)
            self.assertEqual(code, 1)
            self.assertIn("cli.on_rust_service.AAAA.peak_resident_bytes_max", text)

    def test_strict_allocation_profile_requires_heap_counts_and_its_peak_scope(self):
        comparison = {"allocations": {"allocated_bytes": matched(), "allocation_count": matched(),
                                      "largest_actor_peak_live_bytes": matched()}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fields = peer_report(comparison, suffix="-allocations")
            group = result(root, "group", **fields)
            self.assertEqual(summarize("--require-primary-metrics", group)[0], 0)
            comparison["allocations"].pop("allocation_count")
            missing = result(root, "missing", **fields)
            code, text = summarize("--require-primary-metrics", missing)
            self.assertEqual(code, 1)
            self.assertIn("/ ipv4: Missing matched primary metrics: allocations.allocation_count", text)

    def test_strict_peer_coverage_preserves_the_other_family(self):
        for transport in ("tcp", "udp"):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as tmp:
                fields = peer_report(peer_comparison(), transport=transport, family="both")
                families = fields["families"]
                valid = result(Path(tmp), "valid", **fields)
                families["ipv6"] = families["ipv4"]
                copied = result(Path(tmp), "copied", **fields)
                del families["ipv6"]
                missing = result(Path(tmp), "missing", **fields)
                for flag in ("--require-results", "--require-primary-metrics"):
                    self.assertEqual(summarize(flag, valid)[0], 0)
                    for path, reason in ((copied, "Wrong address family"), (missing, "No address family result")):
                        code, text = summarize(flag, path)
                        self.assertEqual(code, 1)
                        self.assertIn(reason, text)
                        self.assertIn("/ ipv4 | Traffic · p95 latency", text)
                        self.assertNotIn("/ ipv6 | Traffic · p95 latency", text)

    def test_strict_peer_coverage_rejects_incomplete_or_unfinished_trials(self):
        fields = peer_report(peer_comparison())
        trials = fields["families"]["ipv4"]["trials"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for key, value in (("cleanup_errors", ["stop failed"]), ("failure", "timeout"),
                               ("blocker", "monitor"), ("pending_phase", "retirement")):
                changed = deepcopy(fields)
                changed["families"]["ipv4"]["trials"][-1]["backends"]["c"][key] = value
                path = result(root, key, **changed)
                self.assertIn("Unfinished peer deployment", summarize("--require-results", path)[1])
            del trials[-1]["backends"]["rust"]
            path = result(root, "backend", **fields)
            self.assertIn("Incomplete peer deployment", summarize("--require-results", path)[1])
            trials.pop()
            path = result(root, "trial", **fields)
            self.assertIn("Incomplete peer trials", summarize("--require-results", path)[1])

    def test_strict_peer_workload_rejects_inconsistent_modes_but_plain_render_keeps_old_rows(self):
        for name, fields in (
            ("transport", peer_report(peer_comparison()) | {"profile": "core-traffic-direct-udp"}),
            ("mixed", peer_report(peer_comparison()) | {"comparison_basis": RECEIVER_COMPARISON}),
            ("heap", peer_report(peer_comparison(), suffix="-allocations")),
            ("paced", peer_report(peer_comparison(), core_batch=4, offer_rate=500, ack_deadline_ms=25,
                                  drain_timeout_ms=10000, paced_completion="after-acks")),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = result(Path(tmp), name, **fields)
                self.assertEqual(summarize("--require-results", path)[0], 1)
                if name == "paced":
                    self.assertIn("Traffic · p95 latency", render([path]))

    def test_strict_native_peer_rejects_missing_receiver_probe_cpu(self):
        comparison = peer_comparison()
        del comparison["traffic"]["receiver_cpu_ns"]
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "peer", **peer_report(comparison, family="6"))
            code, text = summarize("--require-primary-metrics", output)
        self.assertEqual(code, 1)
        self.assertIn("Missing matched primary metrics: traffic.receiver_cpu_ns", text)

    def test_paced_peer_reports_overload_without_crediting_missing_outcomes(self):
        traffic = {
            "verified_payload_bytes_per_second": matched(100, 0, None),
            "sender_cpu_ns": matched(), "receiver_cpu_ns": matched(1, 0, None),
            "offered_operations": matched(400, 400, 1), "offer_window_ns": matched(200_000_000, 200_000_000, 1),
            "operations": matched(400, 0, None), "backpressured_operations": matched(0, 0, None),
            "scheduler_missed_operations": matched(0, 400, None), "late_operations": matched(0, 0, None),
            "on_time_operations": matched(400, 0, None), "on_time_operations_per_second": matched(2000, 0, None),
            "on_time_operations_percent": matched(100, 0, 0),
            "scheduler_missed_operations_percent": matched(0, 100, None),
        }
        comparison = idle_and_stop() | peer_startup() | {
            "traffic": traffic,
            "traffic_resources": {"cpu_total_seconds": matched(), "rss_sampled_peak_bytes": matched(),
                                  "rss_complete_sweeps": matched(10, 10, 1)},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            common = peer_report(comparison, offer_rate=2000, ack_deadline_ms=25, drain_timeout_ms=10000,
                                 paced_completion="after-acks")
            output = result(root, "paced", **common)
            code, text = summarize("--require-primary-metrics", output)
            self.assertEqual(code, 0)
            self.assertIn("(1,024 B, window 16, 2,000 offers/s, 25 ms deadline) / ipv4", text)
            self.assertIn("Verified acknowledgements (count) | 400 | 0", text)
            self.assertIn("On-time share of offers (%) | 100 | 0 | —", text)
            self.assertIn("Driver missed share of offers (%) | 0 | 100 | —", text)
            self.assertIn("Paced latency starts at the scheduled release", text)
            self.assertIn("Read CPU and memory alongside on-time acknowledgements", text)
            self.assertNotIn("p95 latency", text)

            del traffic["scheduler_missed_operations"]
            output = result(root, "unaccounted", **common)
            code, text = summarize("--require-primary-metrics", output)
            self.assertEqual(code, 1)
            self.assertIn("Missing matched primary metrics: traffic.scheduler_missed_operations", text)

    def test_mixed_peer_report_requires_both_fixed_senders_and_labels_the_receiver(self):
        comparison = peer_comparison()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixed_senders = {"c_sender": comparison, "rust_sender": comparison}
            fields = peer_report(fixed_senders, suffix="-mixed")
            complete = result(root, "mixed", **fields)
            code, text = summarize("--require-primary-metrics", complete)
            self.assertEqual(code, 0)
            self.assertIn("C receiver median | Rust receiver median", text)
            self.assertIn("/ ipv4 / Official C sender | Traffic · p95 latency", text)
            self.assertIn("/ ipv4 / Rust sender | Traffic · p95 latency", text)
            del fixed_senders["rust_sender"]
            incomplete = result(root, "incomplete", **fields)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("/ ipv4 / Rust sender: No comparable measurements", text)

    def test_strict_fs_transfer_separates_command_and_service_resources(self):
        for profile in ("publication", "download"):
            comparison = idle_and_stop() | {"startup_to_checked_operation_ns": matched(), profile: {
                "elapsed_ns": matched(), "verified_payload_bytes_per_second": matched(),
                "command_resources": {"cpu_total_seconds": matched(), "peak_resident_bytes": matched()},
                "resources": {"cpu_total_seconds": matched(0, 0, None), "rss_sampled_peak_bytes": matched()},
            }}
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                options = {"host": {"system": "Darwin"}, "comparison": comparison}
                valid = result(root, profile, **options)
                code, text = summarize("--require-primary-metrics", valid)
                self.assertEqual(code, 0)
                self.assertIn(f"{profile.capitalize()} · Command · Peak RSS", text)
                self.assertIn(f"{profile.capitalize()} · Sampled peak RSS", text)

                del comparison[profile]["command_resources"]["peak_resident_bytes"]
                del comparison[profile]["resources"]["cpu_total_seconds"]
                missing = result(root, "missing", **options)
                code, text = summarize("--require-primary-metrics", missing)
                self.assertEqual(code, 1)
                self.assertIn(f"{profile}.command_resources.peak_resident_bytes", text)
                self.assertIn(f"{profile}.resources.cpu_total_seconds", text)

    def test_fs_profiles_require_their_own_transfer_and_publication_footprint(self):
        transfer = {"elapsed_ns": matched(), "verified_payload_bytes_per_second": matched(),
                    "command_resources": {"cpu_total_seconds": matched(), "peak_resident_bytes": matched()},
                    "resources": {"cpu_total_seconds": matched(), "rss_sampled_peak_bytes": matched()}}
        common = idle_and_stop() | {"startup_to_checked_operation_ns": matched()}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host = {"system": "FreeBSD"}
            wrong = result(root, "wrong-phase", host=host, profile_id="fs-download",
                           comparison=common | {"publication": transfer})
            code, text = summarize("--require-primary-metrics", wrong)
            self.assertEqual(code, 1)
            self.assertIn("download.elapsed_ns", text)

            publication = common | {"publication": transfer}
            incomplete = result(root, "missing-footprint", host=host, profile_id="fs-publish", comparison=publication)
            code, text = summarize("--require-primary-metrics", incomplete)
            self.assertEqual(code, 1)
            self.assertIn("sqlite_footprint.final_stop.sqlite_allocated_bytes", text)

            publication["sqlite_footprint"] = {"final_stop": {"sqlite_logical_bytes": matched(),
                                                              "sqlite_allocated_bytes": matched()}}
            complete = result(root, "complete", host=host, profile_id="fs-publish", comparison=publication)
            self.assertEqual(summarize("--require-primary-metrics", complete)[0], 0)

    def test_unavailable_measurements_are_visible_but_do_not_satisfy_ci(self):
        with tempfile.TemporaryDirectory() as directory:
            output = result(Path(directory), "ipc", comparison={"rss_sampled_peak_bytes":
                metric(None, None, None) | {"matched_trials": 0, "total_trials": 3, "ratio_trials": 0}})
            summary = StringIO()
            with redirect_stdout(summary):
                code = main(["--require-results", str(output)])
        self.assertEqual(code, 1)
        self.assertIn("Sampled peak RSS (MiB) | — | — | — | 0/3", summary.getvalue())
        self.assertIn("ipc: No comparable measurements", summary.getvalue())

    def test_require_results_reports_missing_cases_without_hiding_the_valid_ones(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = result(root, "peer", comparison={"traffic_network": {
                "loopback_tx_bytes": metric(2048, 1024, .5),
            }})
            summary = StringIO()
            with redirect_stdout(summary):
                code = main(["--require-results", str(output), str(root / "missing")])
        self.assertEqual(code, 1)
        self.assertIn("Traffic · Loopback transmit bytes (KiB) | 2 | 1 | 0.5×", summary.getvalue())
        self.assertIn("missing: No result file", summary.getvalue())

    def test_keeps_workload_context_and_uses_actual_paired_ratio(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "statistics-unix", schema=2, comparison={
                "cli": {"on_c_service": {"wall_seconds_median": metric(0.01, 0.02, 1.8)}},
                "load": {"8": {"p95_ns": metric(500, 200, 0.4), "p99_ns": metric(800, 300, 0.375)}},
            })
            text = render([output.parent])
        self.assertIn("CLI · On C service · Wall time (ms) | 10 | 20 | 1.8×", text)
        self.assertIn("Load (8 in flight) · p95 latency (µs) | 0.5 | 0.2 | 0.4×", text)
        self.assertIn("Load (8 in flight) · p99 latency (µs) | 0.8 | 0.3 | 0.375×", text)
        self.assertIn("CLI rows compare both clients on the same named service", text)
        self.assertIn("separate from daemon resources", text)

    def test_distinguishes_artifacts_with_the_same_workload_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            normal = result(root, "default-load", profile="statistics-unix",
                            comparison={"operations_per_second": metric(100, 200, 2)})
            stress = result(root, "stress-load", profile="statistics-unix", status="failed")
            combined = render([normal.parent, stress])
            standalone = render([normal])
        self.assertIn("statistics-unix [default-load] | Verified operation rate", combined)
        self.assertIn("statistics-unix [stress-load]: Workload did not pass", combined)
        self.assertIn("statistics-unix | Verified operation rate", standalone)

    def test_summary_keeps_the_host_and_builds_with_their_workloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            comparison = {"operations_per_second": metric(100, 200, 2)}
            source = {"revision": "a" * 40, "dirty": False}
            first = result(root, "linux", host={"system": "Linux", "machine": "x86_64"},
                           logical_cpus=4, upstream={"tag": "v0.29.1", "revision": "b" * 40},
                           rust_source=source, comparison=comparison)
            second = result(root, "freebsd", platform="FreeBSD-15.1-amd64",
                            upstream={"kind": "signed-gnu-release", "version": "0.29.0", "archive_sha256": "c" * 64},
                            rust_source=source | {"dirty": True, "uncommitted_sha256": "d" * 64}, comparison=comparison)
            standalone = render([first])
            combined = render([first, second])
        self.assertIn("Host: Linux / x86_64 (4 logical CPUs) · Official C: v0.29.1 bbbbbbbbbbbb · Rust: aaaaaaaaaaaa", standalone)
        self.assertIn("Linux / x86_64 (4 logical CPUs) | v0.29.1 bbbbbbbbbbbb | aaaaaaaaaaaa | linux", combined)
        self.assertIn("FreeBSD-15.1-amd64 | 0.29.0 (signed release, archive cccccccccccc) | "
                      "aaaaaaaaaaaa + worktree dddddddddddd | freebsd", combined)

    def test_distinguishes_same_named_artifacts_from_different_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outputs = []
            for host in ("linux", "macos"):
                parent = root / host
                parent.mkdir()
                outputs.append(result(parent, "ipc", profile="statistics-unix",
                                      comparison={"operations_per_second": metric(100, 200, 2)}))
            text = render(outputs)
        for path in outputs:
            self.assertIn(f"statistics-unix [{path}] | Verified operation rate", text)

    def test_reports_address_families_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "core-traffic-direct-tcp",
                            deployment={"c": {"process_roles_per_peer": ["statistics", "tcp"]},
                                        "rust": {"process_roles_per_peer": ["gnunet-node"],
                                                 "ipc_services_per_peer": ["statistics", "core"]}},
                            settings={"family": "both", "payload_bytes": 8192, "window": 16, "core_batch": 4}, families={
                "ipv4": {"comparison": {
                    "connect_to_core_ns": metric(1_000_000, 2_000_000, 2),
                    "deployment_to_ready_ns": {"sender": metric(1_000_000, 2_000_000, 2)},
                }},
                "ipv6": {"comparison": {"traffic": {"verified_payload_bytes_per_second": metric(1 << 20, 2 << 20, 2)}}},
            })
            text = render([output])
        self.assertIn("(8,192 B, window 16, cork group 4) / ipv4 | Connection request to both CORE events (ms) | 1 | 2 | 2×", text)
        self.assertIn("Sender · Deployment preparation to verified readiness (ms)", text)
        self.assertIn("(8,192 B, window 16, cork group 4) / ipv6 | Traffic · Verified payload rate (MiB/s) | 1 | 2 | 2×", text)
        self.assertIn("C: statistics, tcp; Rust: gnunet-node (IPC services: statistics, core)", text)
        self.assertEqual(text.count("Group lifecycle, CPU and memory reflect these deployed node configurations."), 1)

    def test_blocked_services_and_families_never_yield_comparisons_or_pass_strict_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocked = {"status": "blocked", "blocker": "peerstore-c-monitor-disconnect",
                       "comparison": {"p95_ns": matched(1000, 2000)}}
            service = result(root, "cadet", **blocked)
            peer = result(root, "tcp", status="failed", families={"ipv4": blocked, "ipv6": {"status": "failed"}})
            for output in (service, peer):
                code, text = summarize("--require-primary-metrics", output)
                self.assertEqual(code, 1)
                self.assertIn("Upstream blocker: peerstore-c-monitor-disconnect", text)
                self.assertNotIn("p95 latency", text)
            self.assertIn("tcp / ipv6: Workload did not pass", text)

    def test_failures_show_all_directions_and_phases_before_blockers_and_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            success = result(root, "good", comparison={"p95_ns": matched(1000, 2000)})
            blocked = result(root, "cadet", status="blocked", blocker="monitor")
            failed = result(root, "tcp", status="failed", families={"ipv4": {
                "status": "failed", "failure": "timeout", "trials": [{"backends": {
                    "c_to_c": {"pending_phase": "warmup", "path": "ipv4-1-c_to_c", "failure": "timeout"},
                    "rust_to_c": {"pending_phase": "traffic", "path": "ipv4-1-rust_to_c",
                                  "failure": "disconnect\n| <bad>" + "!" * 500},
                    "c_to_rust": {"blocker": "monitor", "blocked_actors": ["sender-peerstore"]},
                }}]}})
            code, text = summarize("--require-results", success, blocked, failed, root / "missing")
        self.assertEqual(code, 1)
        self.assertLess(text.index("### Failed (1)"), text.index("### Blocked (1)"))
        self.assertLess(text.index("### Incomplete (1)"), text.index("p95 latency"))
        self.assertIn("c_to_c / warmup [ipv4-1-c_to_c]: timeout", text)
        self.assertEqual(text.count("timeout"), 1)
        self.assertIn(r"rust_to_c / traffic [ipv4-1-rust_to_c]: disconnect \| &lt;bad&gt;", text)
        self.assertNotIn("!" * 240, text)
        self.assertIn("c_to_rust / retirement [trial 1]: Upstream blocker: monitor (sender-peerstore)", text)

    def test_uncorked_checks_never_supply_comparisons(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = result(Path(tmp), "check", check_only=True, families={"ipv4": {
                "status": "passed", "comparison": {"p95_ns": matched(1000, 2000)}}})
            code, text = summarize("--require-results", path)
        self.assertEqual(code, 1)
        self.assertIn("Functional check", text)
        self.assertNotIn("p95 latency", text)

    def test_counted_flush_is_distinguishable_from_historical_paced_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = result(Path(tmp), "tcp", settings={"payload_bytes": 512, "window": 16, "core_batch": 4,
                          "offer_rate": 2000, "ack_deadline_ms": 25, "paced_completion": "counted-flush-v1"},
                          families={"ipv4": {"comparison": {"p95_ns": matched(1000, 2000)}}})
            self.assertIn("counted flush v1", render([path]))

    def test_diagnostics_do_not_count_as_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = result(Path(tmp), "diag", diagnostic=True, families={"ipv4": {
                "status": "passed", "comparison": {"p95_ns": matched(1000, 2000)}}})
            code, text = summarize("--require-results", path)
        self.assertEqual(code, 1)
        self.assertIn("Diagnostic run", text)
        self.assertNotIn("p95 latency", text)

    def test_partial_peer_report_requires_verified_inputs_and_explicit_family_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stats = metric(1000, 500, 0.5) | {"matched_trials": 2, "total_trials": 3}
            families = {"ipv4": {"status": "failed", "comparison": {"p95_ns": stats}},
                        "ipv6": {"status": "passed", "comparison": {"cpu_ns_per_operation": stats}}}
            partial = result(root, "partial", status="failed", inputs_verified=True, families=families)
            broken = result(root, "broken", status="failed", inputs_verified=True, families=families,
                            input_failure="modified input")
            ambiguous = result(root, "ambiguous", status="failed", families={
                "ipv4": {"comparison": {"p95_ns": stats}},
                "ipv6": {"status": "passed", "failure": "socket leaked", "comparison": {"p95_ns": stats}},
            })
            text = render((partial, broken, ambiguous))
        self.assertIn("partial / ipv6 | CPU per verified operation (µs) | 1 | 0.5 | 0.5× | 2/3", text)
        self.assertIn("partial / ipv4: Workload did not pass", text)
        self.assertIn("broken: Workload did not pass", text)
        self.assertIn("input_failure: modified input", text)
        self.assertNotIn("broken / ipv6", text)
        self.assertIn("ambiguous / ipv4: Workload did not pass", text)
        self.assertIn("ambiguous / ipv6: Workload did not pass", text)
        self.assertNotIn("p95 latency", text)

    def test_failed_peer_aggregate_preserves_family_rows_without_passing(self):
        with tempfile.TemporaryDirectory() as tmp:
            fields = peer_report({"p95_ns": matched(1000, 2000, 2)}, family="6")
            output = result(Path(tmp), "partial", status="failed", **fields)
            code, text = summarize("--require-results", output)
        self.assertEqual(code, 1)
        self.assertIn("/ ipv6 | p95 latency (µs) | 1 | 2 | 2×", text)
        self.assertIn("core-traffic-direct-tcp: Aggregate workload did not pass", text)

    def test_rejects_apparently_passed_reports_without_verified_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = {"missing-verification": {"verified": None}, "not-verified": {"verified": False},
                       "not-boolean": {"verified": 1}, "failed-inputs": {"input_failure": "digest changed"},
                       "failed-workload": {"failure": "timeout"}}
            text = render([result(root, name, comparison={"p95_ns": metric(1000, 2000, 2)}, **fields)
                           for name, fields in reports.items()])
        for name in reports:
            self.assertIn(f"{name}: Workload did not pass", text)
        self.assertNotIn("C median", text)

    def test_no_measurements_for_failed_missing_or_incomplete_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            failed = result(root, "failed", status="failed", comparison={"p95_ns": metric(100, 200, 2)})
            incomplete = result(root, "incomplete", comparison={"p95_ns": metric(100, None, None)})
            failure = render([failed, root / "missing" / "result.json", incomplete])
        self.assertIn("failed: Workload did not pass", failure)
        self.assertIn("missing: No result file", failure)
        self.assertIn("incomplete: No comparable measurements", failure)
        self.assertNotIn("C median", failure)

    def test_reports_missing_ratios_without_inventing_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "dht-local-heap-cache", comparison={"load": {"1": {
                "operations_per_second": metric(0, 30, None),
                "p95_ns": metric(True, 20, 20),
            }}})
            text = render([output])
        self.assertIn("Verified operation rate (ops/s) | 0 | 30 | —", text)
        self.assertNotIn("p95 latency", text)

    def test_explains_storage_settings_and_only_displays_notes_for_visible_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            storage = result(root, "datastore-unix", storage_policy={
                "c": "SQLite synchronous=OFF", "rust": "SQLite synchronous=EXTRA, fullfsync=ON",
            }, comparison={"database_bytes_after_stop": metric(1 << 20, 2 << 20, 2)})
            cache = result(root, "dht-cache", storage_policy={"c": "named", "rust": "anonymous", "volatile": True},
                           comparison={"operations_per_second": metric(1, 2, 2)})
            hidden = result(root, "incomplete", comparison={"cli": {"on_c_service": {
                "wall_seconds_median": metric(None, 0.001, None),
            }}}, storage_policy={"c": "unused C", "rust": "unused Rust"})
            text = render([storage, cache, hidden])
        table = text.index("| Workload | Measurement")
        self.assertLess(text.index("datastore-unix: Storage policy — C: SQLite synchronous=OFF; "
                                   "Rust: SQLite synchronous=EXTRA, fullfsync=ON. Ratios compare deployments "
                                   "as configured; durability is not matched."), table)
        self.assertLess(text.index("dht-cache: Storage policy — C: named; Rust: anonymous. Both caches are volatile."),
                        table)
        self.assertEqual(text.count("durability is not matched"), 1)
        self.assertIn("incomplete: No comparable measurements", text)
        self.assertNotIn("unused C", text)
        self.assertNotIn("CLI rows", text)

    def test_storage_scope_uses_the_same_disambiguated_workload_names_as_the_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            comparison = {"operations_per_second": matched()}
            a = result(root, "default", profile="datastore", comparison=comparison,
                       storage_policy={"c": "OFF", "rust": "EXTRA"})
            b = result(root, "matched", profile="datastore", comparison=comparison,
                       storage_policy={"c": "EXTRA", "rust": "EXTRA"})
            text = render([a, b])
        self.assertIn("datastore [default]: Storage policy — C: OFF; Rust: EXTRA.", text)
        self.assertIn("datastore [matched]: Storage policy — C: EXTRA; Rust: EXTRA.\n", text)
        self.assertIn("| datastore [default] | Verified operation rate", text)
        self.assertIn("| datastore [matched] | Verified operation rate", text)

    def test_shows_only_comparable_linux_phase_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "peerstore-unix", comparison={"load": {"1": {"resources": {
                "minor_page_faults": metric(100, 75, 0.75), "major_page_faults": metric(None, None, None),
                "leader_voluntary_context_switches": metric(140, 70, .5),
                "storage_read_bytes": metric(0, 0, None), "storage_write_bytes": metric(1 << 20, 1 << 19, .5),
            }}}})
            text = render([output])
        self.assertIn("Load (1 in flight) · Minor page faults (count) | 100 | 75 | 0.75×", text)
        self.assertIn("Linux counts for the measured phase", text)
        self.assertNotIn("Major page faults", text)
        self.assertIn("Leader voluntary context switches (count) | 140 | 70 | 0.5×", text)
        self.assertIn("Accounted storage reads (MiB) | 0 | 0 | —", text)
        self.assertIn("Accounted storage writes (MiB) | 1 | 0.5 | 0.5×", text)
        self.assertIn("thread group leader", text)
        self.assertIn("include waited-for children", text)

    def test_shows_postload_residency_and_reports_ratio_coverage_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            rss = matched(3 << 20, 6 << 20, 2)
            pss = matched(1 << 20, 2 << 20, 2)
            stop = matched(1000, 2000, 2) | {"ratio_trials": 1}
            output = result(Path(tmp), "ipc", comparison={
                "readiness_resources": {"rss_current_bytes": rss, "pss_current_bytes": pss},
                "postload_idle_resources": {"rss_current_bytes": rss, "rss_sampled_peak_bytes": rss},
                "graceful_stop_ns": stop,
            })
            text = render([output])
        self.assertLess(text.index("At readiness · Current PSS (MiB) | 1 | 2 | 2× | 3/3 | 3/3"),
                        text.index("At readiness · Current RSS (MiB) | 3 | 6 | 2× | 3/3 | 3/3"))
        self.assertIn("Linux PSS apportions resident shared pages", text)
        self.assertIn("Final idle · Current RSS (MiB) | 3 | 6 | 2× | 3/3 | 3/3", text)
        self.assertNotIn("Final idle · Sampled peak RSS", text)
        self.assertIn("Supervised group shutdown (ms) | 0.001 | 0.002 | 2× | 3/3 | 1/3", text)
        self.assertIn("Supervised group shutdown includes polling for process exit and finalizing logs.", text)

    def test_shows_physical_footprint_and_both_rss_measures_at_load_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "ipc", host={"system": "Darwin"}, settings={"load_order": [1, 4]},
                            comparison={"load": {"1": {"resources": {
                "rss_sampled_peak_bytes": matched(6 << 20, 12 << 20, 2),
                "rss_current_bytes": matched(4 << 20, 8 << 20, 2),
                "physical_footprint_current_bytes": matched(3 << 20, 6 << 20, 2),
                "physical_footprint_sampled_peak_bytes": matched(4 << 20, 8 << 20, 2) | {
                    "paired_rust_over_c": [1.5, 2, 2.5],
                },
                "physical_footprint_complete_sweeps": matched(4, 8),
            }}}})
            text = render([output])
        prefix = "Load (1 in flight) · "
        footprint = text.index(prefix + "Current physical footprint (MiB) | 3 | 6 | 2×")
        rss = text.index(prefix + "Current RSS (MiB) | 4 | 8 | 2×")
        peak = text.index(prefix + "Sampled peak RSS (MiB) | 6 | 12 | 2×")
        self.assertLess(footprint, rss)
        self.assertLess(rss, peak)
        self.assertIn(prefix + "Sampled peak physical footprint (MiB) | 4 | 8 | 2× [1.5–2.5×]", text)
        self.assertIn(prefix + "Complete physical footprint sweeps (count) | 4 | 8 | —", text)
        self.assertIn("macOS physical footprint measures memory charged to each process", text)
        self.assertIn("serial load before concurrent load", text)
        self.assertIn("shared pages can count more than once", text)
        self.assertIn("largest complete sweep during the phase", text)

    def test_idle_memory_changes_show_signed_values_without_ratios(self):
        with tempfile.TemporaryDirectory() as tmp:
            change = matched(-1 << 20, 2 << 20, None) | {"matched_trials": 2}
            missing = matched(None, None, None) | {"matched_trials": 0}
            output = result(Path(tmp), "ipc", comparison={"idle_memory_change": {
                "rss_current_bytes": change, "pss_current_bytes": missing,
            }})
            text = render([output])
        self.assertIn("Idle change (final − initial) · Current RSS (MiB) | -1 | 2 | — | 2/3 | —", text)
        self.assertIn("within each trial of the same process group", text)
        self.assertNotIn("Current PSS", text)

    def test_separates_observation_coverage_and_instrumented_allocations(self):
        matched = {"matched_trials": 3, "total_trials": 3, "ratio_trials": 3}
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "workload", resource_clock={"linux_cpu_ticks_per_second": 100}, comparison={
                "load": {"1": {"driver_cpu_ns": metric(10_000_000, 12_000_000, 1.2), "resources": {
                    "rss_complete_sweeps": metric(2, 8, 4) | matched,
                    "cpu_ns_per_operation": metric(10_000, 20_000, None) | (matched | {"ratio_trials": 0}),
                }}},
                "allocations": {"peak_live_bytes": metric(1 << 20, 2 << 20, 2)},
            })
            text = render([output])
        self.assertIn("Load generator CPU (ms) | 10 | 12 | 1.2×", text)
        self.assertIn("Complete RSS sweeps (count) | 2 | 8 | — | 3/3 | —", text)
        self.assertIn("include successful start and end readings; sparse sweeps can miss peaks", text)
        self.assertIn("CPU per verified operation (µs) | 10 | 20 | — | 3/3 | 0/3", text)
        self.assertIn("Allocations · Peak live heap (MiB) | 1 | 2 | 2×", text)
        self.assertIn("DHAT instruments heap allocations in a separate run", text)

    def test_marks_unavailable_cpu_and_rss_without_showing_unsupported_optional_counters(self):
        missing = metric(None, None, None) | {"matched_trials": 0, "total_trials": 3, "ratio_trials": 0}
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "ipc", comparison={
                "readiness_resources": {"rss_current_bytes": missing, "physical_footprint_current_bytes": missing},
                "load": {"1": {"operations_per_second": metric(200, 300, 1.5),
                               "resources": {"cpu_ns_per_operation": missing, "rss_sampled_peak_bytes": missing,
                                             "physical_footprint_complete_sweeps": matched(0, 0, None)}}},
                "cli": {"on_c_service": {"peak_resident_bytes_max": missing}},
            })
            text = render([output])
        self.assertIn("At readiness · Current RSS (MiB) | — | — | — | 0/3 | 0/3", text)
        self.assertIn("Load (1 in flight) · CPU per verified operation (µs) | — | — | — | 0/3 | 0/3", text)
        self.assertIn("Load (1 in flight) · Sampled peak RSS (MiB) | — | — | — | 0/3 | 0/3", text)
        self.assertIn("CLI · On C service · Maximum command peak RSS (MiB) | — | — | — | 0/3 | 0/3", text)
        self.assertNotIn("physical footprint", text)
        self.assertNotIn("No comparable measurements", text)

    def test_reports_cpu_attribution_and_qualified_total_for_the_same_phase(self):
        matched = {"matched_trials": 3, "total_trials": 3, "ratio_trials": 3}
        with tempfile.TemporaryDirectory() as tmp:
            output = result(Path(tmp), "peer", resource_clock={"linux_cpu_ticks_per_second": 100}, comparison={
                "traffic_resources": {
                    "cpu_user_seconds": metric(.05, .06, 1.2) | matched,
                    "cpu_system_seconds": metric(.01, .02, 2) | matched,
                    "cpu_total_seconds": metric(.06, .08, 1.33) | matched,
                },
            })
            text = render([output])
        self.assertIn("Traffic · User CPU time (ms) | 50 | 60 | — | 3/3 | —", text)
        self.assertIn("Traffic · System CPU time (ms) | 10 | 20 | — | 3/3 | —", text)
        self.assertIn("Traffic · CPU time (ms) | 60 | 80 | 1.33× | 3/3 | 3/3", text)
        self.assertIn("Linux group CPU ratios omit pairs within the clock tick allowance", text)


if __name__ == "__main__":
    unittest.main()
