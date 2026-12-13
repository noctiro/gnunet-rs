"""Render paired benchmark results as a Markdown step summary."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
from html import escape
import json
from pathlib import Path
from sys import float_info

from executable_footprint import pairs as executable_pairs, render_pairs as render_footprint
from peer_contract import FAMILIES, Mode, check_family, workload_mode
from peer_pairings import RECEIVER_COMPARISON, SENDER_SECTIONS
from sqlite_footprint import METRICS as SQLITE_METRICS


# Select timings, rates, and resource measurements useful in a quick comparison.
# The reports retain all other percentiles and per-process observations.
METRICS = {
    "startup_to_checked_operation_ns": ("Startup to first verified operation", "ms", 1_000_000),
    "activation_to_checked_operation_ns": ("Activation to first verified operation", "ms", 1_000_000),
    "first_activation_to_checked_operation_ns": ("First request to verified reply", "ms", 1_000_000),
    "restart_activation_to_checked_operation_ns": ("First request after manager restart to verified persisted reply", "ms", 1_000_000),
    "restart_startup_to_checked_operation_ns": ("Manager restart to verified control reply", "ms", 1_000_000),
    "restart_graceful_stop_ns": ("Shutdown of restarted manager and child", "ms", 1_000_000),
    "child_stop_ns": ("Managed service stop", "ms", 1_000_000),
    "child_restart_to_checked_operation_ns": ("Managed service restart to first verified operation", "ms", 1_000_000),
    "restart_to_checked_operation_ns": ("Restart to first verified persisted read", "ms", 1_000_000),
    "startup_to_ready_ns": ("Startup to first verified DHT reply", "ms", 1_000_000),
    "startup_to_listeners_ns": ("Startup to all listeners", "ms", 1_000_000),
    "startup_to_listener_ns": ("Deployment preparation to verified readiness", "ms", 1_000_000),
    "deployment_to_ready_ns": ("Deployment preparation to verified readiness", "ms", 1_000_000),
    "connect_to_core_ns": ("Connection request to both CORE events", "ms", 1_000_000),
    "graceful_stop_ns": ("Supervised group shutdown", "ms", 1_000_000),
    "operations_per_second": ("Verified operation rate", "ops/s", 1),
    "verified_notifications_per_second": ("Verified notification rate", "notifications/s", 1),
    "offered_operations": ("Scheduled offers", "count", 1),
    "operations": ("Verified acknowledgements", "count", 1),
    "offer_window_ns": ("Scheduled offer window", "ms", 1_000_000),
    "backpressured_operations": ("Offers skipped at the in-flight limit", "count", 1),
    "scheduler_missed_operations": ("Offers missed by the driver scheduler", "count", 1),
    "late_operations": ("Acknowledgements after the deadline", "count", 1),
    "on_time_operations": ("Acknowledgements within the deadline", "count", 1),
    "on_time_operations_per_second": ("On-time acknowledgement rate", "ops/s", 1),
    "on_time_operations_percent": ("On-time share of offers", "%", 1),
    "scheduler_missed_operations_percent": ("Driver missed share of offers", "%", 1),
    "backpressured_operations_percent": ("Backpressured share of offers", "%", 1),
    "files_per_second": ("Scan rate", "files/s", 1),
    "verified_payload_bytes_per_second": ("Verified payload rate", "MiB/s", 1 << 20),
    "verified_record_bytes_per_second": ("Verified record rate", "MiB/s", 1 << 20),
    "verified_public_keys_per_second": ("Verified public key derivation rate", "keys/s", 1),
    "p50_ns": ("p50 latency", "µs", 1_000),
    "p95_ns": ("p95 latency", "µs", 1_000),
    "p99_ns": ("p99 latency", "µs", 1_000),
    "elapsed_ns": ("Timed work", "ms", 1_000_000),
    "driver_cpu_ns": ("Load generator CPU", "ms", 1_000_000),
    "sender_cpu_ns": ("CORE sender probe CPU", "ms", 1_000_000),
    "receiver_cpu_ns": ("CORE receiver probe CPU", "ms", 1_000_000),
    "observation_elapsed_ns": ("Resource observation window", "ms", 1_000_000),
    "rss_complete_sweeps": ("Complete RSS sweeps", "count", 1),
    "physical_footprint_complete_sweeps": ("Complete physical footprint sweeps", "count", 1),
    "wall_seconds_median": ("Wall time", "ms", 0.001),
    "cpu_total_seconds": ("CPU time", "ms", 0.001),
    "cpu_user_seconds": ("User CPU time", "ms", 0.001),
    "cpu_system_seconds": ("System CPU time", "ms", 0.001),
    "cpu_ns_per_operation": ("CPU per verified operation", "µs", 1_000),
    "cpu_seconds_mean": ("Mean CPU time", "ms", 0.001),
    "minor_page_faults": ("Minor page faults", "count", 1),
    "major_page_faults": ("Major page faults", "count", 1),
    "leader_voluntary_context_switches": ("Leader voluntary context switches", "count", 1),
    "leader_involuntary_context_switches": ("Leader involuntary context switches", "count", 1),
    "storage_read_bytes": ("Accounted storage reads", "MiB", 1 << 20),
    "storage_write_bytes": ("Accounted storage writes", "MiB", 1 << 20),
    "loopback_tx_bytes": ("Loopback transmit bytes", "KiB", 1 << 10),
    "loopback_tx_packets": ("Loopback transmit packets", "count", 1),
    "tcp_retransmitted_segments": ("TCP segments retransmitted", "count", 1),
    "overhead_bytes_per_payload_byte": ("Extra loopback bytes per verified payload byte", "B/B", 1),
    "rss_current_bytes": ("Current RSS", "MiB", 1 << 20),
    "rss_sampled_peak_bytes": ("Sampled peak RSS", "MiB", 1 << 20),
    "pss_current_bytes": ("Current PSS", "MiB", 1 << 20),
    "physical_footprint_current_bytes": ("Current physical footprint", "MiB", 1 << 20),
    "physical_footprint_sampled_peak_bytes": ("Sampled peak physical footprint", "MiB", 1 << 20),
    "peak_resident_bytes": ("Peak RSS", "MiB", 1 << 20),
    "peak_resident_bytes_median": ("Median command peak RSS", "MiB", 1 << 20),
    "peak_resident_bytes_max": ("Maximum command peak RSS", "MiB", 1 << 20),
    "database_bytes_after_stop": ("Database size after stop", "MiB", 1 << 20),
    "sqlite_logical_bytes": ("SQLite logical file bytes", "MiB", 1 << 20),
    "sqlite_allocated_bytes": ("SQLite allocated filesystem bytes", "MiB", 1 << 20),
    "allocated_bytes": ("Total allocated heap", "MiB", 1 << 20),
    "allocation_count": ("Heap allocations", "count", 1),
    "peak_live_bytes": ("Peak live heap", "MiB", 1 << 20),
    "largest_actor_peak_live_bytes": ("Largest process peak live heap", "MiB", 1 << 20),
    "live_blocks_at_peak": ("Live allocations at peak", "count", 1),
    "live_bytes_at_exit": ("Live heap at exit", "MiB", 1 << 20),
    "live_blocks_at_exit": ("Live allocations at exit", "count", 1),
}
RESIDENCY = {"readiness_resources": "At readiness", "idle_resources": "Initial idle", "postload_idle_resources": "Final idle"}
IDLE_MEMORY_CHANGE = "idle_memory_change"
ARM_LIFECYCLE = "arm-lifecycle"
ARM_ON_DEMAND = "arm-on-demand"
ARM_RESOURCE_PHASES = {"activation_resources": "Activation", "child_stop_resources": "Managed service stop",
                       "child_restart_resources": "Managed service restart",
                       "first_activation_resources": "First request",
                       "restart_activation_resources": "First request after manager restart"}
CONTEXT = {**RESIDENCY, **ARM_RESOURCE_PHASES,
           IDLE_MEMORY_CHANGE: "Idle change (final − initial)",
           "retention_baseline": "After initial load and quiet interval",
           "idle_after_round": "After quiet interval",
           "connection_resources": "Connection setup", "connection_network": "Connection setup",
           "traffic_resources": "Traffic", "traffic_network": "Traffic", "traffic": "Traffic",
           "on_c_service": "On C service", "on_rust_service": "On Rust service", "cli": "CLI",
           "command_resources": "Command",
           "primary_actor_resources": "Primary service",
           "sqlite_footprint": "SQLite footprint",
           "seeded_stop": "After seed and stop", "final_stop": "After load and stop"}
PAIR_FIELDS = {"c_median", "rust_median", "median_rust_over_c"}
FAILURE_FIELDS = {"failure", "input_failure"}
PAGE_FAULTS = {"minor_page_faults", "major_page_faults"}
CONTEXT_SWITCHES = {"leader_voluntary_context_switches", "leader_involuntary_context_switches"}
STORAGE_IO = {"storage_read_bytes", "storage_write_bytes"}
OBSERVATION_METRICS = {"observation_elapsed_ns", "rss_complete_sweeps", "physical_footprint_complete_sweeps"}
SAMPLED_PEAKS = {"rss_sampled_peak_bytes", "physical_footprint_sampled_peak_bytes"}
MEMORY_ORDER = ("pss_current_bytes", "physical_footprint_current_bytes",
                "physical_footprint_sampled_peak_bytes", "rss_current_bytes", "rss_sampled_peak_bytes")
CPU_ATTRIBUTION = {"cpu_user_seconds", "cpu_system_seconds"}
WITHOUT_RATIO = OBSERVATION_METRICS | CPU_ATTRIBUTION | {
    "offered_operations", "offer_window_ns", "on_time_operations_percent",
    "scheduler_missed_operations_percent", "backpressured_operations_percent",
}
PACED_OUTCOMES = ("offered_operations", "offer_window_ns", "operations", "backpressured_operations",
                  "scheduler_missed_operations", "late_operations", "on_time_operations",
                  "on_time_operations_per_second")
PRIMARY_RESOURCES = {"cpu_total_seconds", "cpu_ns_per_operation", "cpu_seconds_mean", "rss_current_bytes",
                     "rss_sampled_peak_bytes", "peak_resident_bytes", "peak_resident_bytes_max"}
NATIVE_SERVICE_RESOURCES = {"Linux", "Darwin", "FreeBSD"}
# Hyperfine's Unix timer returns wait4 RSS; its Windows timer reports CPU only.
COMMAND_RSS = {"Linux", "Darwin", "FreeBSD"}
TRANSFER_PHASES = ("publication", "download")
FS_TRANSFER_PROFILES = {"fs-publish": "publication", "fs-download": "download"}
IPC_PRIMARY_LOAD = ("operations_per_second", "p95_ns")
IPC_BYTE_RATES = ("verified_payload_bytes_per_second", "verified_record_bytes_per_second")
IPC_WATCH_RATE = "verified_notifications_per_second"
RETENTION_NATIVE_MEMORY = {"Linux": "pss_current_bytes", "Darwin": "physical_footprint_current_bytes"}


@dataclass(frozen=True)
class Section:
    name: str
    rows: tuple[tuple[str, ...], ...] = ()
    problem: str | None = None
    notes: tuple[str, ...] = ()
    storage: str | None = None
    basis: str | None = None
    build: tuple[str, str, str] | None = None
    category: str = "Incomplete"
    details: tuple[str, ...] = ()


def number(value, *, signed=False):
    return type(value) in (int, float) and (-float_info.max if signed else 0) <= value <= float_info.max


def mapping(value):
    return value if isinstance(value, dict) else {}


def at(node, path):
    for key in path:
        node = mapping(node).get(key)
    return node


def ipc_primary_load(settings):
    # Older reports identify the rate through either the payload or the watcher settings.
    legacy = settings.get("payload_rate_metric")
    if "payload_rate_metric" in settings and legacy not in IPC_BYTE_RATES:
        return ()
    if "watchers_per_update" in settings:
        if legacy is not None or "payload_bytes" in settings:
            return ()
        legacy = IPC_WATCH_RATE
    rate = settings.get("load_rate_metric", legacy)
    if rate is None and "load_rate_metric" not in settings and "payload_bytes" not in settings:
        return IPC_PRIMARY_LOAD
    if rate not in (*IPC_BYTE_RATES, IPC_WATCH_RATE) or (legacy is not None and rate != legacy):
        return ()
    count = settings.get("watchers_per_update" if rate == IPC_WATCH_RATE else "payload_bytes")
    if type(count) is not int or count < 1:
        return ()
    return (*IPC_PRIMARY_LOAD, rate)


def primary_paths(report, comparison):
    """Select primary metrics from the workload and the capabilities it uses."""
    system = at(report, ("host", "system"))
    if not isinstance(system, str) or not system:
        return ()
    settings = mapping(report.get("settings"))
    participants = mapping(report.get("participants"))
    with_families = "families" in report
    profile_id = report.get("profile_id")
    fs_transfer = FS_TRANSFER_PROFILES.get(profile_id) if isinstance(profile_id, str) else None
    allocations = "valgrind" in participants or "allocations" in comparison
    if allocations:
        peak = "largest_actor_peak_live_bytes" if with_families else "peak_live_bytes"
        return [("allocations", key) for key in ("allocated_bytes", "allocation_count", peak)]

    paths = []

    def keys(prefix, names):
        paths.extend((*prefix, name) for name in names)

    def group(prefix):
        if system in NATIVE_SERVICE_RESOURCES:
            keys(prefix, ("cpu_total_seconds", "rss_sampled_peak_bytes"))

    def residency():
        if system in NATIVE_SERVICE_RESOURCES:
            paths.extend((phase, "rss_current_bytes") for phase in RESIDENCY)
            paths.append(("readiness_resources", "cpu_total_seconds"))
        paths.append(("graceful_stop_ns",))

    def command(prefix):
        keys(prefix, ("wall_seconds_median", "cpu_seconds_mean"))
        if system in COMMAND_RSS:
            paths.append((*prefix, "peak_resident_bytes_max"))

    def service_commands(cases=(None,)):
        for side in ("on_c_service", "on_rust_service"):
            prefix = ("cli", side)
            for case in cases:
                command(prefix if case is None else (*prefix, case))

    if with_families:
        keys(("deployment_to_ready_ns",), ("sender", "receiver"))
        paths.append(("connect_to_core_ns",))
        keys(("traffic",), ("verified_payload_bytes_per_second", "sender_cpu_ns", "receiver_cpu_ns"))
        if settings.get("offer_rate") is not None:
            # Paced overload can validly yield no ACK latency samples.
            keys(("traffic",), PACED_OUTCOMES)
            paths.append(("traffic_resources", "rss_complete_sweeps"))
        else:
            paths.append(("traffic", "p95_ns"))
        group(("traffic_resources",))
        residency()
    elif report.get("profile") in (ARM_LIFECYCLE, ARM_ON_DEMAND):
        paths.append(("startup_to_checked_operation_ns",))
        if report["profile"] == ARM_ON_DEMAND:
            keys((), ("first_activation_to_checked_operation_ns", "restart_startup_to_checked_operation_ns",
                      "restart_activation_to_checked_operation_ns", "restart_graceful_stop_ns"))
            phases = ("first_activation_resources", "restart_activation_resources")
        else:
            keys((), ("activation_to_checked_operation_ns", "child_stop_ns", "child_restart_to_checked_operation_ns"))
            phases = ("activation_resources", "child_stop_resources", "child_restart_resources")
        for phase in phases:
            group((phase,))
        residency()
        if "hyperfine" in participants:
            service_commands()
    elif transfers := ([fs_transfer] if fs_transfer else [name for name in TRANSFER_PHASES if name in comparison]):
        paths.append(("startup_to_checked_operation_ns",))
        for transfer in transfers:
            keys((transfer,), ("elapsed_ns", "verified_payload_bytes_per_second"))
            paths.append((transfer, "command_resources", "cpu_total_seconds"))
            if system in COMMAND_RSS:
                paths.append((transfer, "command_resources", "peak_resident_bytes"))
            group((transfer, "resources"))
        residency()
        if profile_id == "fs-publish":
            keys(("sqlite_footprint", "final_stop"), SQLITE_METRICS)
    elif "concurrency" in settings or "window" in settings:
        parallel = settings.get("concurrency", settings.get("window"))
        if type(parallel) is not int or parallel <= 1:
            return ()
        if "concurrency" in settings:
            paths.append(("startup_to_checked_operation_ns",))
        else:
            keys((), ("startup_to_listeners_ns", "startup_to_ready_ns"))
        if "retained_records" in settings:
            paths.append(("restart_to_checked_operation_ns",))
            for phase in ("seeded_stop", "final_stop"):
                keys(("sqlite_footprint", phase), SQLITE_METRICS)
        working_sets = mapping(at(report, ("authority", "working_sets")))
        if "authority" in report and not working_sets:
            return ()
        roots = [("working_sets", name, "load") for name in working_sets] or [("load",)]
        load_metrics = (ipc_primary_load(settings) if "concurrency" in settings or "load_rate_metric" in settings
                        else IPC_PRIMARY_LOAD)
        if not load_metrics:
            return ()
        for root in roots:
            for count in (1, parallel):
                load = (*root, str(count))
                keys(load, load_metrics)
                group((*load, "resources"))
                if settings.get("primary_actor"):
                    group((*load, "primary_actor_resources"))
        residency()
        if report.get("profile") == "statistics-churn-unix" or "retention_rounds" in settings:
            count = settings.get("retention_rounds")
            if type(count) is not int or count < 2 or len(mapping(comparison.get("retention_rounds"))) != count:
                return ()
            memory = ("rss_current_bytes",)
            if native_memory := RETENTION_NATIVE_MEMORY.get(system):
                memory += (native_memory,)
            keys(("retention_baseline",), memory)
            for index in map(str, range(1, count + 1)):
                round_path = ("retention_rounds", index)
                keys(round_path, IPC_PRIMARY_LOAD)
                group((*round_path, "resources"))
                keys((*round_path, "idle_after_round"), memory)
                keys((*round_path, IDLE_MEMORY_CHANGE), memory)
        cli_record_types = settings.get("cli_record_types")
        if cli_record_types is not None:
            if "hyperfine" not in participants or not names(cli_record_types):
                return ()
            service_commands(cli_record_types)
        elif "hyperfine" in participants:
            service_commands()
    elif "hyperfine" in participants or "wall_seconds_median" in comparison:
        command(())
        if profile_id == "ecc":
            if type(settings.get("keys")) is not int or settings["keys"] < 1:
                return ()
            paths.append(("verified_public_keys_per_second",))
        for field, metric in (("bytes", "verified_payload_bytes_per_second"), ("files", "files_per_second")):
            if field in settings:
                if type(settings[field]) is not int or settings[field] < 1:
                    return ()
                paths.append((metric,))
    return paths


def primary_pair_complete(pair, path, system, planned):
    matched, total = pair.get("matched_trials"), pair.get("total_trials")
    if (not PAIR_FIELDS <= pair.keys() or type(matched) is not int or type(total) is not int
            or total < 1 or not 0 <= matched <= total or (planned is not None and total != planned)):
        return False
    medians = pair["c_median"], pair["rust_median"]
    command_peak = path[-1] in ("peak_resident_bytes_max", "peak_resident_bytes")
    if matched != total:
        unavailable = pair.get("freebsd_zero_rss_trials")
        if not (system == "FreeBSD" and command_peak and type(unavailable) is int and matched + unavailable == total):
            return False
        if not matched:
            return medians == (None, None) and pair["median_rust_over_c"] is None and pair.get("ratio_trials") == 0
    return all(number(value, signed=IDLE_MEMORY_CHANGE in path) and (not command_peak or value > 0)
               for value in medians)


def primary_problem(report, comparison):
    # A missing host must not downgrade a POSIX measurement to time-only.
    # Hyperfine's Windows export has CPU, but no native command peak RSS.
    system = at(report, ("host", "system"))
    if system not in (*NATIVE_SERVICE_RESOURCES, "Windows"):
        return "Unknown measurement host"
    if system == "Windows" and ("families" in report or "startup_to_checked_operation_ns" in comparison
                                or "startup_to_ready_ns" in comparison):
        return "No Windows service resource contract"
    expected = primary_paths(report, comparison)
    if not expected:
        return "Missing primary measurement scope"
    planned = at(report, ("settings", "trials"))
    if planned is not None and (type(planned) is not int or planned < 1):
        return "Invalid planned trial count"
    missing = [".".join(path) for path in expected
               if not primary_pair_complete(mapping(at(comparison, path)), path, system, planned)]
    if missing:
        shown = ", ".join(missing[:4])
        return f"Missing matched primary metrics: {shown}" + (f" (+{len(missing) - 4} more)" if len(missing) > 4 else "")
    return None


def pairs(node, path=()):
    if isinstance(node, dict):
        if PAIR_FIELDS <= node.keys():
            yield path, node
        else:
            # Prefer the platform's point-in-time accounting in the existing
            # memory row positions without moving unrelated measurements.
            memory = (key for key in MEMORY_ORDER if key in node)
            for key in node:
                field = next(memory) if key in MEMORY_ORDER else key
                yield from pairs(node[field], (*path, field))


def context(path):
    result = []
    parts = iter(path)
    for part in parts:
        if part == "load":
            count = next(parts, "")
            result.append(f"Load ({count} in flight)" if count.isdecimal() else "Load")
        elif part == "retention_rounds":
            result.append(f"Churn round {next(parts, '')}".rstrip())
        elif part == IDLE_MEMORY_CHANGE and path[0] == "retention_rounds":
            result.append("Idle change from baseline")
        elif part != "resources":
            label = part.replace("_", " ")
            result.append(CONTEXT.get(part, label[:1].upper() + label[1:]))
    return result


def display_number(value):
    return f"{value:.3g}" if 0 < abs(value) < 0.001 else f"{value:,.3f}".rstrip("0").rstrip(".")


def display_ratio(pair):
    ratio = pair["median_rust_over_c"]
    if not number(ratio):
        return "—"
    value = f"{ratio:.3g}×"
    samples = pair.get("paired_rust_over_c")
    if isinstance(samples, list) and (defined := [sample for sample in samples if number(sample)]):
        low, high = f"{min(defined):.3g}", f"{max(defined):.3g}"
        if low != high:
            return f"{value} [{low}–{high}×]"
    return value


def comparison_rows(comparison):
    for path, pair in pairs(comparison):
        metric_index = next((index for index in reversed(range(len(path))) if path[index] in METRICS), None)
        if metric_index is None:
            continue
        metric = path[metric_index]
        # A sampled peak is useful under load; readiness and quiet rows show
        # the directly observed residency at their checkpoint.
        snapshot = any(part in RESIDENCY for part in path)
        if snapshot and metric in (CPU_ATTRIBUTION | OBSERVATION_METRICS | SAMPLED_PEAKS):
            continue
        idle_change = IDLE_MEMORY_CHANGE in path
        c, rust = pair["c_median"], pair["rust_median"]
        if metric == "physical_footprint_complete_sweeps" and c == rust == 0:
            continue
        label, unit, scale = METRICS[metric]
        matched, total = pair.get("matched_trials"), pair.get("total_trials")
        coverage_known = type(matched) is int and type(total) is int and total > 0 and 0 <= matched <= total
        available = number(c, signed=idle_change) and number(rust, signed=idle_change) and (not coverage_known or matched > 0)
        if available:
            converted = c / scale, rust / scale
            if not all(number(value, signed=idle_change) for value in converted):
                continue
            values = tuple(map(display_number, converted))
        elif not idle_change and c is None and rust is None and coverage_known and matched == 0 and metric in PRIMARY_RESOURCES:
            values = ("—", "—")
        else:
            continue
        parts = context(path[:metric_index] + path[metric_index + 1:])
        coverage = f"{matched}/{total}" if coverage_known else "—"
        ratios = pair.get("ratio_trials")
        show_ratio = not idle_change and metric not in WITHOUT_RATIO
        ratio_coverage = (f"{ratios}/{total}"
                          if show_ratio and coverage_known and type(ratios) is int and 0 <= ratios <= matched else "—")
        yield path, available, (" · ".join([*parts, f"{label} ({unit})"]), *values,
                     display_ratio(pair) if show_ratio and available else "—", coverage, ratio_coverage)


def cell(value):
    return escape(" ".join(str(value).split())).replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def names(value):
    if isinstance(value, list) and value and all(isinstance(item, str) and item.strip() for item in value):
        return ", ".join(value)
    return None


def deployment_roles(deployment):
    if not isinstance(deployment, dict):
        return None
    sides = []
    for key, label in (("c", "C"), ("rust", "Rust")):
        side = deployment.get(key)
        if not isinstance(side, dict) or not (roles := names(side.get("process_roles_per_peer"))):
            return None
        services = names(side.get("ipc_services_per_peer"))
        sides.append(f"{label}: {roles}" + (f" (IPC services: {services})" if services else ""))
    return "; ".join(sides)


def storage_scope(report):
    storage = mapping(report.get("storage_policy"))
    c, rust = (storage.get(side) for side in ("c", "rust"))
    if not all(isinstance(value, str) and value.strip() for value in (c, rust)):
        return None
    detail = (" Both caches are volatile." if storage.get("volatile") is True else
              " Ratios compare deployments as configured; durability is not matched." if c != rust else "")
    return f"Storage policy — C: {c}; Rust: {rust}.{detail}"


def scope_notes(name, report, paths):
    deployment = mapping(report.get("deployment"))
    if build_type := at(report, ("reference_build", "build_type")):
        yield f"Official C actors use Meson `{build_type}`; Rust actors use Cargo `release`."
    arm = report.get("profile") in (ARM_LIFECYCLE, ARM_ON_DEMAND)
    if arm:
        yield "ARM resource phases sample the manager process. Lifecycle timings include managed service transitions."
    if report.get("profile") == ARM_ON_DEMAND:
        yield ("Both ARM managers run the same C STATISTICS service. First request timings include the same C client and "
               "end after it returns the verified reply.")
    if roles := deployment_roles(deployment):
        detail = (" Group lifecycle, CPU and memory reflect these deployed node configurations."
                  if any(path[0] != "allocations" for path in paths) else "")
        yield f"{name}: processes per peer — {roles}.{detail}"
    if dependencies := names(deployment.get("shared_dependencies")):
        yield f"{name}: both deployments run {dependencies}. Primary service rows exclude these dependencies."
        if isinstance(statistics := deployment.get("statistics"), str):
            yield f"{name}: {statistics}."

    if any(path[0] == "cli" for path in paths):
        yield ("CLI rows compare both clients on the same named service, including launch, option and "
               "configuration processing, IPC and exit. These measurements are separate from daemon resources.")
    if at(report, ("settings", "load_order")) and any(path[0] == "load" for path in paths):
        yield ("Local IPC runs serial load before concurrent load on the same service instance. "
               "The concurrent phase includes the state left by the serial phase.")
    if any(path[-1] == "files_per_second" for path in paths):
        yield ("FS scan timing includes launch, traversal, writing the progress stream and exit. "
               "The complete scan is checked before and after timed runs, with extraction disabled.")
    if any(path[0] == "download" for path in paths):
        yield ("Both FS deployments run the same Rust downloader against local content. "
               "The recovered file is checked outside the download clock.")
    if any(path[0] == "allocations" for path in paths):
        yield "DHAT instruments heap allocations in a separate run. Peak live heap is distinct from process RSS."
        scope = report.get("allocation_scope")
        if isinstance(scope, dict) and isinstance(actor := scope.get("actor"), str):
            yield f"{name}: DHAT covers {actor} from launch to exit, excluding supporting services and the driver."
        if isinstance(scope, dict) and isinstance(group := scope.get("deployment"), str):
            yield (f"{name}: DHAT covers {group}, excluding the load generator and helper commands. "
                   "Cumulative allocations are summed; process peaks are not.")
    if any(path[0] in ("connection_network", "traffic_network") for path in paths):
        yield ("Network counters cover the private loopback interface in both directions, including control traffic. "
               "These are software interface counters.")
        if any(path[-1] == "tcp_retransmitted_segments" for path in paths):
            yield "TCP retransmits are namespace totals."
    if any(path[-1] == "offered_operations" for path in paths):
        yield ("Paced latency starts at the scheduled release and covers acknowledged payloads. "
               "Read CPU and memory alongside on-time acknowledgements, verified payload rate, skipped offers and "
               "late acknowledgements: equal offered load can produce different amounts of completed work.")
    if readiness := {path[-1] for path in paths if path[0] == "readiness_resources"}:
        yield "Readiness resources are sampled once after the readiness clock ends, before the initial idle interval."
        if "cpu_total_seconds" in readiness:
            scope = "Readiness CPU accumulates from each measured daemon's launch through its sample."
            if "retained_records" in mapping(report.get("settings")):
                scope += " For retained DATASTORE, this is the reopened deployment."
            yield scope
    if any(path[-1] == "graceful_stop_ns" for path in paths):
        if arm:
            yield "ARM shutdown verifies retirement of both the manager and the managed service."
        else:
            yield "Supervised group shutdown includes polling for process exit and finalizing logs."
    memory = {path[-1] for path in paths} & set(MEMORY_ORDER)
    if "pss_current_bytes" in memory:
        yield "Linux PSS apportions resident shared pages among processes and is reported at checkpoints."
    if memory & {"physical_footprint_current_bytes", "physical_footprint_sampled_peak_bytes"}:
        yield ("macOS physical footprint measures memory charged to each process by the kernel. "
               "Group peaks use complete physical footprint sweeps. Compare footprint separately from RSS or PSS.")
    if any(path[0] == IDLE_MEMORY_CHANGE for path in paths):
        yield "Idle changes subtract initial residency from final residency within each trial of the same process group."
    if any(path[0] == "retention_rounds" for path in paths):
        yield ("Each churn operation opens a connection, verifies SET/GET and closes it. Round idle changes subtract "
               "the warmed checkpoint from each later checkpoint within the same process group.")
    if not arm and memory & {"rss_current_bytes", "rss_sampled_peak_bytes"}:
        yield "Group RSS sums resident pages across processes, so shared pages can count more than once."
    if "rss_sampled_peak_bytes" in memory:
        yield ("The sampled ARM RSS peak is the largest manager RSS reading during the phase." if arm else
               "The sampled group RSS peak is the largest complete sweep during the phase.")
    if any("peak_resident_bytes_max" in path for path in paths):
        yield "Command RSS summarizes the per-invocation high-water marks within each trial."
    if any("peak_resident_bytes" in path for path in paths):
        yield "Command peak RSS is the native exit high-water mark, separate from the service group sweeps."
    if at(report, ("host", "system")) == "FreeBSD" and any(
            path[-1] in ("peak_resident_bytes", "peak_resident_bytes_max") for path in paths):
        yield "FreeBSD command RSS excludes trials with a zero high-water mark; coverage counts only matched peaks."
    if at(report, ("host", "system")) == "Linux" and any(
            path[-1] in ("cpu_seconds_mean", "peak_resident_bytes", "peak_resident_bytes_max") for path in paths):
        yield ("Linux wait4 CPU can include descendants the command waited for. "
               "The RSS high-water mark can include their peaks or memory inherited at fork; "
               "it is not simultaneous process tree RSS.")
    if any(CPU_ATTRIBUTION.intersection(path) for path in paths):
        yield "User and system CPU rows show attribution. Compare ratios using total CPU or CPU per operation."
    clocks = report.get("resource_clock")
    if isinstance(clocks, dict) and clocks.get("linux_cpu_ticks_per_second") and any(
            "cpu_ns_per_operation" in path or "cpu_total_seconds" in path for path in paths):
        yield "Linux group CPU ratios omit pairs within the clock tick allowance."
    if any(path[-1] == "observation_elapsed_ns" for path in paths):
        yield ("The sampler's window includes setup and collection around the timed work. "
               "Group CPU sums the explicitly sampled processes; descendants are not discovered or included automatically.")
    if any(path[-1] in ("rss_complete_sweeps", "physical_footprint_complete_sweeps") for path in paths):
        yield "Complete sweep counts include successful start and end readings; sparse sweeps can miss peaks."
    if any(PAGE_FAULTS.intersection(path) for path in paths):
        yield "Page faults are Linux counts for the measured phase."
    if any(CONTEXT_SWITCHES.intersection(path) for path in paths):
        yield "Linux context switch counts cover each process's thread group leader."
    if any(STORAGE_IO.intersection(path) for path in paths):
        yield "Linux storage byte counts are kernel accounting and can include waited-for children."
    if any(path[0] == "sqlite_footprint" for path in paths):
        yield "SQLite footprint includes the database and any remaining journal, WAL and shared-memory files."


def build_context(report):
    def text(value):
        return value.strip() if isinstance(value, str) else ""

    host = mapping(report.get("host"))
    platform = text(report.get("platform")) or " / ".join(filter(None, (text(host.get("system")),
                                                                        text(host.get("machine")))))
    cpus = report.get("logical_cpus")
    if platform and type(cpus) is int and cpus > 0:
        platform += f" ({cpus} logical CPUs)"

    upstream = mapping(report.get("upstream"))
    official = " ".join(filter(None, (text(upstream.get("tag")), text(upstream.get("revision"))[:12])))
    if upstream.get("kind") == "signed-gnu-release":
        version, archive = text(upstream.get("version")), text(upstream.get("archive_sha256"))[:12]
        if version and archive:
            official = f"{version} (signed release, archive {archive})"

    source = mapping(report.get("rust_source"))
    native = text(source.get("revision"))[:12]
    if native and source.get("dirty") is True:
        dirty = text(source.get("uncommitted_sha256"))[:12]
        native += f" + worktree {dirty}" if dirty else " (modified worktree)"

    if platform and official and native:
        return platform, official, native
    return None


def measured_section(name, report_name, report, comparison, *, require_primary=False):
    measurements = list(comparison_rows(comparison))
    if not measurements:
        return Section(name, problem="No comparable measurements")
    paths, available, rows = zip(*measurements)
    comparable = any(available)
    problem = None if comparable else "No comparable measurements"
    if comparable and require_primary:
        problem = primary_problem(report, mapping(comparison))
    return Section(name, rows, problem, tuple(scope_notes(report_name, report, paths)),
                   storage_scope(report) if comparable else None, build=build_context(report))


def result_path(path):
    if path.is_dir() or path.suffix != ".json":
        path /= "result.json"
    return path


def artifact_name(path):
    return path.parent.name if path.name == "result.json" else path.stem


def outcome_section(name, report, *, blocked=False):
    def brief(value):
        text = " ".join(str(value).split())
        return text if len(text) <= 240 else text[:239] + "…"

    details = []
    failures = set()
    trials = report.get("trials")
    for index, trial in enumerate(trials if isinstance(trials, list) else (), 1):
        for side, backend in mapping(mapping(trial).get("backends")).items():
            row = mapping(backend)
            if "failure" not in row and "blocker" not in row:
                continue
            location = brief(row.get("path", f"trial {index}"))
            phase = brief(row.get("pending_phase", "retirement" if "blocker" in row else "unknown phase"))
            if "failure" in row:
                reason = brief(row["failure"])
                failures.add(reason)
            else:
                actors = names(row.get("blocked_actors"))
                reason = f"Upstream blocker: {brief(row['blocker'])}" + (f" ({brief(actors)})" if actors else "")
            details.append(f"{brief(side)} / {phase} [{location}]: {reason}")
    for field in ("failure", "input_failure"):
        if field in report and brief(report[field]) not in failures:
            details.insert(0, f"{field}: {brief(report[field])}")
    if blocked and not failures:
        return Section(name, problem=f"Upstream blocker: {brief(report.get('blocker', 'unknown'))}",
                       category="Blocked", details=tuple(details))
    return Section(name, problem="Workload did not pass", category="Failed", details=tuple(details))


def result_sections(name, report, *, require_primary=False, strict=False, expected=None):
    if not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] not in (1, 2):
        yield Section(name, problem="Unsupported result schema")
        return
    if isinstance(report.get("profile"), str) and report["profile"].strip():
        name = report["profile"]
    verified = report.get("inputs_verified") is True and FAILURE_FIELDS.isdisjoint(report)
    if verified and report.get("status") == "blocked" and "families" not in report:
        yield outcome_section(name, report, blocked=True)
        return
    passed = report.get("status") == "passed"
    partial = report.get("status") in ("failed", "blocked") and "families" in report
    if not verified or not (passed or partial):
        yield outcome_section(name, report)
        return
    if "families" not in report and (expected or (strict and (name.startswith("core-traffic-direct-")
                                                             or report.get("check_only") is True))):
        yield Section(name, problem="Missing peer trials")
        return
    if "families" in report:
        families, settings = report["families"], mapping(report.get("settings"))
        choice = settings.get("family")
        chosen = FAMILIES.get(choice) if isinstance(choice, str) else None
        if not isinstance(families, dict) or not (chosen or families):
            yield Section(name, problem="No address family comparison")
            return
        case = name
        payload, window = settings.get("payload_bytes"), settings.get("window")
        if type(payload) is int and type(window) is int and 0 < payload and 0 < window:
            rate, deadline = settings.get("offer_rate"), settings.get("ack_deadline_ms")
            pacing = f", {rate:,} offers/s, {deadline} ms deadline" if (
                type(rate) is int and rate > 0 and type(deadline) is int and deadline > 0) else ""
            batch = settings.get("core_batch")
            cork = f", cork group {batch}" if type(batch) is int and batch > 1 else ""
            if pacing and settings.get("paced_completion") == "counted-flush-v1":
                pacing += ", counted flush v1"
            case = f"{name} ({payload:,} B, window {window}{cork}{pacing})"
        basis = report.get("comparison_basis")
        if basis not in (None, RECEIVER_COMPARISON):
            yield Section(name, problem="Unsupported peer comparison basis")
            return
        mode = None
        comparison = report.get("diagnostic") is not True and report.get("check_only") is not True
        if strict and (expected or comparison) and any(mapping(row).get("status") == "passed" for row in families.values()):
            try:
                mode = workload_mode(report, expected)
            except (KeyError, TypeError, ValueError, AttributeError) as error:
                yield Section(name, problem=f"Invalid peer workload: {error}")
                return
        family_problem = False
        for family in chosen or families:
            section = families.get(family)
            title = f"{case} / {family}"
            if mode and mapping(section).get("status") == "passed":
                try:
                    check_family(family, section, settings, mode)
                except (KeyError, TypeError, ValueError, AttributeError) as error:
                    family_problem = True
                    yield Section(title, problem=f"Invalid peer trials: {error}")
                    continue
            if not isinstance(section, dict):
                result = Section(title, problem="No address family result")
            elif section.get("status") == "blocked" and FAILURE_FIELDS.isdisjoint(section):
                result = outcome_section(title, section, blocked=True)
            elif (section.get("status", "passed" if passed and not strict else None) != "passed"
                  or not FAILURE_FIELDS.isdisjoint(section)):
                result = outcome_section(title, section)
            elif report.get("diagnostic") is True:
                result = Section(title, problem="Diagnostic run, no performance comparison")
            elif mode is Mode.UNCORKED:
                result = Section(title, notes=(f"{title}: uncorked throughput check passed.",))
            elif report.get("check_only") is True:
                result = Section(title, problem="Functional check, no performance comparison")
            elif basis == RECEIVER_COMPARISON:
                comparisons = mapping(section.get("comparison"))
                for sender, key in SENDER_SECTIONS.items():
                    sender_label = "Official C" if sender == "c" else "Rust"
                    result = measured_section(f"{title} / {sender_label} sender", name, report,
                                              comparisons.get(key), require_primary=require_primary)
                    family_problem |= result.problem is not None
                    yield replace(result, basis=basis)
                continue
            else:
                result = measured_section(title, name, report, section.get("comparison"),
                                          require_primary=require_primary)
            family_problem |= result.problem is not None
            yield result
        if partial and not family_problem:
            yield Section(name, problem="Aggregate workload did not pass", category="Failed")
    else:
        yield measured_section(name, name, report, report.get("comparison"), require_primary=require_primary)


def render_sections(sections):
    tables = {None: [], RECEIVER_COMPARISON: []}
    builds, storage, notes = {}, [], {}
    problems = {category: [] for category in ("Failed", "Blocked", "Incomplete")}
    for section in sections:
        tables[section.basis].extend((section.name, *row) for row in section.rows)
        if section.build is not None:
            builds.setdefault(section.build, []).append(section.name)
        if section.storage is not None:
            storage.append((section.name, section.storage))
        for scope in section.notes:
            notes[scope] = None
        if section.problem is not None:
            problems[section.category].append(section)
    result = ["## GNUnet performance comparisons", ""]
    for category, group in problems.items():
        if group:
            result.extend([f"### {category} ({len(group)})", ""])
            for section in group:
                result.append(f"- {cell(section.name)}: {cell(section.problem)}.")
                result.extend(f"  - {cell(detail)}" for detail in section.details)
            result.append("")
    if len(builds) == 1:
        host, official, native = next(iter(builds))
        result.extend([f"Host: {cell(host)} · Official C: {cell(official)} · Rust: {cell(native)}", ""])
    elif builds:
        result.extend(["| Host | Official C | Rust | Workloads |", "| --- | --- | --- | --- |"])
        for build, workloads in builds.items():
            result.append("| " + " | ".join(map(cell, (*build, ", ".join(workloads)))) + " |")
        result.append("")
    if storage:
        result.extend(f"- {cell(name)}: {cell(scope)}" for name, scope in storage)
        result.append("")
    for basis, table in tables.items():
        if not table:
            continue
        subject = " receiver" if basis == RECEIVER_COMPARISON else ""
        if subject:
            result.extend(["### Peer receiver comparison", "",
                           "Each comparison holds the sender implementation fixed and varies the receiver. Group resources "
                           "cover both peers. The sender initiates the connection.", ""])
        result.extend([f"| Workload | Measurement | C{subject} median | Rust{subject} median | Paired Rust / C | "
                       "Matched trials | Ratio trials |", "| --- | --- | ---: | ---: | ---: | ---: | ---: |"])
        result.extend("| " + " | ".join(map(cell, row)) + " |" for row in table)
        result.append("")
    if any(tables.values()):
        result.append("Ratios are medians of defined matched trial ratios, with their observed range when it varies. "
                      "— means unavailable.")
    if notes:
        result.append("")
        result.extend(f"- {cell(note)}" for note in notes)
    return "\n".join(result)


def collect(paths, *, require_primary=False, require_results=False, peer_plan=None):
    measured, footprints = [], set()
    for path in dict.fromkeys(map(result_path, paths)):
        name = artifact_name(path)
        try:
            with path.open(encoding="utf-8") as stream:
                report = json.load(stream)
        except FileNotFoundError:
            measured.append((path, Section(name, problem="No result file")))
        except (OSError, ValueError, RecursionError):
            measured.append((path, Section(name, problem="Unreadable result")))
        else:
            sections = result_sections(name, report, require_primary=require_primary,
                                       strict=require_primary or require_results,
                                       expected=peer_plan[name] if peer_plan is not None else None)
            measured.extend((path, section) for section in sections)
            footprints.update(executable_pairs(report))
    names = Counter(section.name for _, section in measured)
    artifact_names = Counter((section.name, artifact_name(path)) for path, section in measured)
    sections = []
    for path, section in measured:
        name = section.name
        if names[name] > 1:
            artifact = artifact_name(path)
            section = replace(section, name=f"{name} [{artifact if artifact_names[name, artifact] == 1 else path}]")
        sections.append(section)
    return sections, footprints


def render_comparisons(sections, footprints):
    measurements = render_sections(sections)
    footprint = render_footprint(footprints)
    return f"{measurements}\n\n{footprint}" if footprint else measurements


def render(paths):
    return render_comparisons(*collect(paths))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", type=Path, metavar="RESULT",
                        help="a result JSON file or a workload directory containing result.json")
    parser.add_argument("--require-results", action="store_true",
                        help="fail when a selected workload has no successful comparable result")
    parser.add_argument("--require-primary-metrics", action="store_true",
                        help="require successful results with matched primary timing, CPU and memory or heap metrics")
    args = parser.parse_args(argv)
    sections, footprints = collect(args.results, require_primary=args.require_primary_metrics,
                                   require_results=args.require_results)
    print(render_comparisons(sections, footprints))
    return int((args.require_results or args.require_primary_metrics) and
               any(section.problem is not None for section in sections))


if __name__ == "__main__":
    raise SystemExit(main())
