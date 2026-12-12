"""Matched trial summaries shared by the component and peer runners."""
import math
from statistics import median

from command_resources import FREEBSD_ZERO_RSS
from group_resources import GROUP_COMPLETE_SWEEP_METRICS, GROUP_METRICS, GROUP_PEAK_METRICS, MEMORY_METRICS, READINESS_METRICS
from resources import CPU_METRICS


TIMING_METRICS = ("elapsed_ns", "operations_per_second", "p50_ns", "p95_ns", "p99_ns")
LOAD_METRICS = (*TIMING_METRICS, "driver_cpu_ns")
_CPU_TOTAL = "cpu_total_seconds"


def order(trial):
    return ("c", "rust") if trial % 2 == 0 else ("rust", "c")


def paired(c, rust, *, eligible=None):
    pairs = list(zip(c, rust, strict=True))
    if eligible is None:
        eligible = [True] * len(pairs)
    matched = [(a, b) for a, b in pairs if a is not None and b is not None]
    ratios = [b / a if allowed and a and b is not None else None
              for (a, b), allowed in zip(pairs, eligible, strict=True)]
    available_ratios = [ratio for ratio in ratios if ratio is not None]
    c_mid, rust_mid = map(median, zip(*matched)) if matched else (None, None)
    return {"c_median": c_mid, "rust_median": rust_mid, "paired_rust_over_c": ratios,
            "median_rust_over_c": median(available_ratios) if available_ratios else None,
            "matched_trials": len(matched), "ratio_trials": len(available_ratios), "total_trials": len(pairs)}


def comparison(trials, metric, *, ratio_eligible=None):
    sides = ("c", "rust")
    backends = [trial["backends"] for trial in trials]
    eligible = ([all(ratio_eligible(trial[side]) for side in sides) for trial in backends]
                if ratio_eligible is not None else None)
    return paired(*([metric(trial[side]) for trial in backends] for side in sides), eligible=eligible)


def _cpu_value(phase, metric):
    total = phase["total"]
    if metric != _CPU_TOTAL:
        return total[metric]
    user, system = total["cpu_user_seconds"], total["cpu_system_seconds"]
    return None if user is None or system is None else user + system


def _cpu_ratio_eligible(phase, metric=_CPU_TOTAL):
    quantization = phase.get("cpu_quantization_seconds")
    if quantization is not None and metric != _CPU_TOTAL:
        # The phase allowance covers the sum of the user and system counters.
        quantization /= len(CPU_METRICS)
    cpu = _cpu_value(phase, metric)
    # Seconds are converted and summed after sampling integer clock ticks.
    # Floating-point rounding at the allowance must not enable a ratio.
    return cpu is not None and (quantization is None or (
        cpu > quantization and not math.isclose(cpu, quantization, rel_tol=1e-12)
    ))


def _cpu_comparison(trials, phase, metric=_CPU_TOTAL):
    return comparison(trials, lambda row: _cpu_value(phase(row), metric),
                      ratio_eligible=lambda row: _cpu_ratio_eligible(phase(row), metric))


def _resource_totals(trials, phase, metrics):
    return {
        metric: (_cpu_comparison(trials, phase, metric) if metric in (_CPU_TOTAL, *CPU_METRICS)
                 else comparison(trials, lambda row: phase(row)["total"][metric]))
        for metric in (_CPU_TOTAL, *metrics)
    }


def group_comparison(trials, phase, *, completed=None):
    result = {
        **_resource_totals(trials, phase, GROUP_METRICS),
        "observation_elapsed_ns": comparison(trials, lambda row: phase(row).get("observation_elapsed_ns")),
        **{metric: comparison(trials, lambda row: phase(row)["total"].get(metric))
           for metric in GROUP_COMPLETE_SWEEP_METRICS},
    }
    if completed is not None:
        def cpu_per_operation(row):
            count = completed(row)
            if type(count) is not int or count < 0:
                raise ValueError("CPU cost requires a nonnegative verified operation count")
            cpu = _cpu_value(phase(row), _CPU_TOTAL)
            return None if cpu is None or count == 0 else cpu * 1e9 / count

        result["cpu_ns_per_operation"] = comparison(trials, cpu_per_operation,
                                                     ratio_eligible=lambda row: _cpu_ratio_eligible(phase(row)))
    return result


def _idle_memory_change(initial, final, metric):
    before, after = initial["total"][metric], final["total"][metric]
    if before is None or after is None:
        return None
    start_actors, end_actors = initial.get("actors", {}), final.get("actors", {})
    # A fresh process with the same role does not retain the original process's memory.
    if not start_actors or start_actors.keys() != end_actors.keys() or not all(
        (identity := actor.get("process_identity")) is not None and
        identity == end_actors[name].get("process_identity")
        for name, actor in start_actors.items()
    ):
        return None
    return after - before


def _memory_change_comparison(trials, initial, final):
    return {metric: comparison(trials, lambda row: _idle_memory_change(initial(row), final(row), metric),
                               ratio_eligible=lambda _: False)
            for metric in MEMORY_METRICS}


def lifecycle_comparison(trials):
    def readiness(row):
        return row["readiness_resources"]

    return {
        "readiness_resources": _resource_totals(trials, readiness, READINESS_METRICS),
        **{phase: group_comparison(trials, lambda row: row[phase])
           for phase in ("idle_resources", "postload_idle_resources")},
        "idle_memory_change": _memory_change_comparison(trials, lambda row: row["idle_resources"],
                                                       lambda row: row["postload_idle_resources"]),
        "graceful_stop_ns": comparison(trials, lambda row: row["graceful_stop_ns"]),
    }


def retention_comparison(trials, count):
    def baseline(row):
        return row["retention_baseline"]

    def memory(phase):
        return {metric: comparison(trials, lambda row: phase(row)["total"][metric]) for metric in MEMORY_METRICS}

    rounds = {}
    for index in map(str, range(1, count + 1)):
        def idle(row):
            return row["retention_rounds"][index]["idle_after_round"]

        def load(row):
            return row["retention_rounds"][index]["load"]

        rounds[index] = {
            **ipc_load_comparison(trials, load, metrics=("operations_per_second", "p95_ns", "p99_ns")),
            "idle_after_round": memory(idle),
            "idle_memory_change": _memory_change_comparison(trials, baseline, idle),
        }
    return {"retention_baseline": memory(baseline), "retention_rounds": rounds}


def ipc_load_comparison(trials, phase, *, metrics=LOAD_METRICS, primary_actor=None):
    def resources(row):
        return phase(row)["resources"]

    result = {
        **{metric: comparison(trials, lambda row: phase(row)[metric]) for metric in metrics},
        "resources": group_comparison(trials, resources, completed=lambda row: phase(row)["operations_completed"]),
    }
    if primary_actor is not None:
        def actor_phase(row):
            group = resources(row)
            allowance = group["cpu_quantization_seconds"]
            return {"total": group["actors"][primary_actor],
                    "cpu_quantization_seconds": None if allowance is None else allowance / len(group["actors"])}

        result["primary_actor_resources"] = {
            "cpu_total_seconds": _cpu_comparison(trials, actor_phase),
            **{metric: comparison(trials, lambda row: actor_phase(row)["total"][metric])
               for metric in GROUP_PEAK_METRICS},
        }
    return result


def command_peak(trials, metric):
    result = paired(*([trial[side][metric] for trial in trials] for side in ("c", "rust")))
    unavailable = 0
    for trial in trials:
        missing = [trial[side] for side in ("c", "rust") if trial[side][metric] is None]
        if missing and all(row.get("rss_unavailable") == FREEBSD_ZERO_RSS for row in missing):
            unavailable += 1
    if unavailable:
        result["freebsd_zero_rss_trials"] = unavailable
    return result


def command_comparison(trials):
    """Summarize Hyperfine command measurements across matched trials."""
    return {"peak_resident_bytes_max": command_peak(trials, "peak_resident_bytes_max")} | {
        metric: paired(*([value(trial[side]) for trial in trials] for side in ("c", "rust")))
        for metric, value in {
            "wall_seconds_median": lambda row: row["wall_seconds"]["median"],
            "cpu_seconds_mean": lambda row: row["cpu_seconds_mean"]["total"],
            "cpu_user_seconds": lambda row: row["cpu_seconds_mean"].get("user"),
            "cpu_system_seconds": lambda row: row["cpu_seconds_mean"].get("system"),
            "peak_resident_bytes_median": lambda row: row["peak_resident_bytes_median"],
        }.items()
    }


def command_work_comparison(trials, count, rate_metric):
    """Pair command metrics with a rate for the same verified work per invocation."""
    results = [trial["results"] for trial in trials]

    def rates(side):
        for pair in results:
            wall = pair[side]["wall_seconds"]["median"]
            yield count / wall if wall > 0 else None

    return {**command_comparison(results), rate_metric: paired(rates("c"), rates("rust"))}


def transfer_comparison(trials, key):
    """Pair verified command work, command usage, and supporting service usage."""
    def transfer(row):
        return row[key]

    commands = [{side: transfer(row)["command_resources"] for side, row in trial["backends"].items()}
                for trial in trials]
    usage = command_peak(commands, "peak_resident_bytes")
    cpu = {metric: comparison(trials, lambda row: transfer(row)["command_resources"][metric])
           for metric in ("cpu_user_seconds", "cpu_system_seconds", "cpu_total_seconds")}
    return {
        **{metric: comparison(trials, lambda row: transfer(row)[metric])
           for metric in ("elapsed_ns", "verified_payload_bytes_per_second")},
        "command_resources": {**cpu, "peak_resident_bytes": usage},
        "resources": group_comparison(trials, lambda row: transfer(row)["resources"]),
    }
