#!/usr/bin/env python3
"""Measure equivalent operations on normal GNUnet C and Rust actors."""
import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from cli import commands, exact_stdout, measure
import datastore_ipc
from dhat import METRICS as HEAP_METRICS, Profiler
from daemon_compare.processes import private_environment
from daemon_compare.sqlite_witness import MAGIC as SQLITE_MAGIC, database_witness
from execution import UpstreamBlocked, recording
from group_resources import GroupSampler
from ipc_workload import MAX_OPERATIONS, MAX_TIMEOUT, STARTUP_RETRY_SECONDS, ReadinessPending, connect, remaining
from profiles import PROFILES, DeferredWorkload, Deployment, Preparation
from reporting import (LOAD_METRICS, command_comparison, comparison, ipc_load_comparison, lifecycle_comparison,
                       order, retention_comparison)
from retirement import MONITOR_BLOCKER, PerformanceHarness as Harness, Retirement
import sqlite_footprint


REOPEN_FOOTPRINT_PHASES = ("seeded_stop", "final_stop")
CHURN_PROFILE = "statistics-churn"
DEFAULT_RETENTION_ROUNDS = 4
MAX_RETENTION_ROUNDS = 12


def load_phases(args):
    return (1, args.concurrency)


def check_starting(owned):
    if (code := owned["process"].poll()) is not None:
        row = owned["row"]
        raise RuntimeError(f"{row['name']} exited during startup (status {code}); see {row['stderr']}")


def wait_for_operation(owned, endpoint, check, deadline):
    while True:
        try:
            with connect(endpoint, deadline, before_retry=lambda: check_starting(owned)) as peer:
                check(peer, deadline)
                return time.monotonic_ns()
        except ReadinessPending:
            check_starting(owned)
            time.sleep(min(STARTUP_RETRY_SECONDS, remaining(deadline)))


def load_case(workload, fixture, args, sampler, *, clients, warmup, **workload_options):
    load = {}
    observation = (lambda: sampler.measure(load, "load")) if sampler is not None else nullcontext
    result = workload.exercise(fixture.endpoint, warmup=warmup, operations=args.operations,
                               concurrency=clients, timeout=args.timeout, measurement=observation, **workload_options)
    if sampler is None:
        # An instrumented run proves workload completion without native timings.
        return {key: result[key] for key in ("warmup_completed", "operations_completed", "concurrency")}
    return load | result


def exercise(workload, fixture, args, row, sampler):
    rounds_count = args.retention_rounds
    phases = load_phases(args)
    span = args.operations + args.warmup
    row["load"] = loads = {}
    for index, clients in enumerate(phases):
        options = {"sequence_offset": index * span} if rounds_count is not None else {}
        loads[str(clients)] = load_case(workload, fixture, args, sampler, clients=clients, warmup=args.warmup, **options)
    if sampler is None:
        return
    quiet = sampler.quiet("postload-idle", args.idle_seconds)
    if rounds_count is not None:
        row["retention_baseline"] = quiet
        row["retention_rounds"] = rounds = {}
        for index in range(1, rounds_count + 1):
            # No sequence is reused for a counter across measured blocks.
            offset = len(phases) * span + (index - 1) * args.operations
            load = load_case(workload, fixture, args, sampler, clients=args.concurrency, warmup=0, sequence_offset=offset)
            checkpoint = rounds[str(index)] = {"load": load}
            quiet = sampler.quiet(f"retention-{index}-idle", args.idle_seconds)
            checkpoint["idle_after_round"] = quiet
    row["postload_idle_resources"] = quiet


def backend(harness, actors, args, profile, preparation, runtime, trial, implementation, row, *, profiler=None):
    root = runtime / f"{trial}-{implementation}"
    root.mkdir(mode=0o700)
    harness.env = private_environment(root, empty_path=True)
    fixture = profile.configure(root)
    dependencies = fixture.dependencies_for(implementation)
    paths = (fixture.endpoint, *(dep.endpoint for dep in dependencies))
    if any(len(os.fsencode(path)) > 95 for path in paths):
        raise ValueError("the private Unix socket path is too long; set TMPDIR to a short directory")
    retained = harness.output / f"{trial}-{implementation}.conf"
    row["configuration"] = harness.record_configuration(fixture.path, copy_to=retained)
    programs = actors.programs
    c_env = actors.reference.environment
    env = harness.env | (c_env if implementation == "c" else {})
    options = ["-c", str(fixture.path), "-L", "ERROR"]
    name = f"{trial}-{implementation}-{args.profile}"
    c_role = profile.reference_service[1] if profile.reference_service is not None else "service"
    service = f"c_{c_role}" if implementation == "c" else "rust_service"
    actor = [str(programs[service]), *options]

    def launch(*, restarting=False):
        suffix = "-reopened" if restarting else ""
        label = name + suffix
        support = {}
        started = time.monotonic_ns()
        for dependency in dependencies:
            role = dependency.reference_role
            helper = support[role] = harness.start(
                f"{trial}-{implementation}-{role}-support{suffix}", [str(programs[f"c_{role}"]), *options],
                env=harness.env | c_env, cwd=root)
            if role == "peerstore":
                harness.ready_peerstore(helper, dependency.endpoint)
            else:
                harness.ready(helper, dependency.endpoint, capture=False, interval=STARTUP_RETRY_SECONDS)
        support_ns = time.monotonic_ns() - started
        active = (preparation.bind(Deployment(fixture, env))
                  if isinstance(preparation, DeferredWorkload) else preparation)
        check = active.reopen.ready if restarting else active.ready
        started = time.monotonic_ns()
        deadline = time.monotonic() + args.timeout
        if profiler is None:
            owned = harness.start(label, actor, env=env, cwd=root)
        else:
            owned = harness.start(label, profiler.arguments(label, actor, cwd=root), env=profiler.environment(env))
        verified = wait_for_operation(owned, fixture.endpoint, check, deadline)
        elapsed = support_ns + verified - started
        return owned, support, elapsed, active

    def stop(owned, support):
        monitors = [support["peerstore"]] if args.profile == "cadet-local" else []
        retirement = Retirement(harness, actors.reference, monitors)
        started = time.monotonic_ns()
        harness.finish(owned, require_stop=True, timeout=args.timeout)
        for dependency in reversed(support.values()):
            retirement.finish(dependency, timeout=args.timeout)
        if retirement.blocked:
            row.update(blocker=MONITOR_BLOCKER, blocked_actors=retirement.blocked)
        return time.monotonic_ns() - started

    owned, support, elapsed, workload = launch()
    if profiler is None:
        row["startup_to_checked_operation_ns"] = elapsed
    reopen = workload.reopen
    if reopen is not None:
        deadline = time.monotonic() + args.timeout
        with connect(fixture.endpoint, deadline) as peer:
            reopen.seed(peer, deadline)
        stop(owned, support)
        harness.check(name + "-original-listeners-retired", not any(map(os.path.lexists, paths)))
        with database_witness(fixture.database) as original:
            harness.check(name + "-seeded-sqlite", original["header"] == SQLITE_MAGIC.hex(), original)
            row["sqlite_footprint"] = {"seeded_stop": sqlite_footprint.snapshot(fixture.database)}
            harness.check(name + "-configuration-before-restart", harness.configurations_unchanged())
            owned, support, row["restart_to_checked_operation_ns"], workload = launch(restarting=True)
            with database_witness(fixture.database) as current:
                harness.check(name + "-reopened-original-sqlite", current == original, current)

    observation = nullcontext()
    if profiler is None:
        members = {args.profile: owned["process"]} | {role: dep["process"] for role, dep in support.items()}
        observation = GroupSampler(members, args.sample_interval)
    with observation as sampler:
        if sampler is not None:
            row["readiness_resources"] = sampler.readiness()
            row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
        if workload.before_load is not None:
            workload.before_load(f"{trial}-{implementation}", fixture, harness.env)
        exercise(workload, fixture, args, row, sampler)

    if args.hyperfine is not None:
        command = profile.command
        pairs = commands({"c": programs[f"c_{command.reference_role}"], "rust": programs["rust_client"]},
                         [*options, *command.arguments], c_env, order(trial))
        # Prepare the same observable state after every load case.
        deadline = time.monotonic() + args.timeout
        with connect(fixture.endpoint, deadline) as peer:
            workload.ready(peer, deadline)
        row["cli"] = measure(harness, programs["hyperfine"], pairs, exact_stdout(command.stdout),
                             output=harness.output / f"{trial}-{implementation}-hyperfine.json",
                             runs=args.cli_runs, warmup=args.cli_warmup, timeout=args.timeout)
    verify = reopen.verify if reopen is not None else profile.check_drained
    if verify is not None:
        deadline = time.monotonic() + args.timeout
        with connect(fixture.endpoint, deadline) as peer:
            verify(peer, deadline)
    elapsed = stop(owned, support)
    if profiler is not None:
        row["heap"] = profiler.collect(name, actor, owned["process"])
    elif "blocker" not in row:
        row["graceful_stop_ns"] = elapsed
    if fixture.database is not None:
        with fixture.database.open("rb") as database:
            if database.read(len(SQLITE_MAGIC)) != SQLITE_MAGIC:
                raise ValueError("benchmark did not produce an SQLite database")
        if reopen is not None:
            final_storage = sqlite_footprint.snapshot(fixture.database)
            row["sqlite_footprint"]["final_stop"] = final_storage
            row["database_bytes_after_stop"] = final_storage["files"]["database"]["logical_bytes"]
        else:
            row["database_bytes_after_stop"] = fixture.database.stat().st_size


def compare(trials, args):
    if args.valgrind is not None:
        return {"allocations": {metric: comparison(trials, lambda row: row["heap"][metric])
                                for metric in HEAP_METRICS.values()}}
    load = {}
    profile = PROFILES[args.profile]
    rate = profile.load_rate_metric
    metrics = (*LOAD_METRICS, rate) if rate is not None else LOAD_METRICS
    for clients in map(str, (1, args.concurrency)):
        def phase(row):
            return row["load"][clients]

        load[clients] = ipc_load_comparison(trials, phase, metrics=metrics,
                                            primary_actor=args.profile if profile.separate_primary_resources else None)
    result = {
        "startup_to_checked_operation_ns": comparison(trials, lambda row: row["startup_to_checked_operation_ns"]),
        **lifecycle_comparison(trials),
        "load": load,
    }
    if args.hyperfine is not None:
        result["cli"] = {
            f"on_{backend}_service": command_comparison([trial["backends"][backend]["cli"]["results"] for trial in trials])
            for backend in ("c", "rust")
        }
    if "database_bytes_after_stop" in trials[0]["backends"]["c"]:
        result["database_bytes_after_stop"] = comparison(trials, lambda row: row["database_bytes_after_stop"])
    if args.retained_records is not None:
        result["restart_to_checked_operation_ns"] = comparison(trials, lambda row: row["restart_to_checked_operation_ns"])
        result["sqlite_footprint"] = {
            phase: {metric: comparison(trials, lambda row: row["sqlite_footprint"][phase][metric])
                    for metric in sqlite_footprint.METRICS}
            for phase in REOPEN_FOOTPRINT_PHASES
        }
    if args.retention_rounds is not None:
        result.update(retention_comparison(trials, args.retention_rounds))
    return result


def run(args):
    args.output = args.output.absolute()
    profile = PROFILES[args.profile]
    report = {"schema": 2, "profile": args.profile + "-unix",
              "platform": platform.platform(), "logical_cpus": os.cpu_count(),
              "settings": {name: getattr(args, name) for name in (
                  "trials", "operations", "warmup", "concurrency", "timeout", "idle_seconds",
                  "sample_interval", "cli_runs", "cli_warmup")}, "trials": []}
    report["settings"]["load_order"] = load_phases(args)
    if args.retention_rounds is not None:
        report["settings"]["retention_rounds"] = args.retention_rounds
    if profile.storage_policy is not None:
        report["storage_policy"] = profile.storage_policy
    if profile.separate_primary_resources:
        report["settings"]["primary_actor"] = args.profile
    report["settings"]["startup_retry_seconds"] = STARTUP_RETRY_SECONDS
    if profile.load_rate_metric is not None:
        report["settings"]["load_rate_metric"] = profile.load_rate_metric
    if args.payload_bytes is not None:
        unit = profile.payload.unit
        report["profile"] += f" ({args.payload_bytes:,} B {unit})"
        report["settings"]["payload_bytes"] = args.payload_bytes
    if args.retained_records is not None:
        report["profile"] += " / populated SQLite reopen"
        report["settings"]["retained_records"] = args.retained_records
    if args.valgrind is not None:
        report["profile"] += " / allocations"
        report["allocation_scope"] = {
            "actor": profile.service,
            "window": "launch through graceful exit",
            "includes_dependencies_or_workload_driver": False,
        }
        for name in ("idle_seconds", "sample_interval", "cli_runs", "cli_warmup", "startup_retry_seconds"):
            report["settings"].pop(name, None)
    with recording(args.output, report) as bind:
        targets = {"rust_service": ("bin", profile.service, f"apps/{profile.service}/Cargo.toml")}
        receipts = {"rust_service": args.rust_service_build}
        extra = {}
        if args.hyperfine is not None:
            targets["rust_client"] = profile.command.rust_target
            receipts["rust_client"] = args.rust_client_build
            extra["hyperfine"] = args.hyperfine.resolve(strict=True)
        if args.valgrind is not None:
            extra["valgrind"] = args.valgrind.resolve(strict=True)
        reference_profile = profile.reference_service[0] if profile.reference_service is not None else args.profile
        inputs = bind(args.reference, reference_profile,
                      targets=targets, receipts=receipts, extra=extra,
                      build_probe=profile.build_probe, driver_build=args.c_driver_build)
        with tempfile.TemporaryDirectory(prefix="gn-perf-") as directory:
            runtime = Path(directory)
            with Harness(args.output, {}, report=report) as harness:
                profiler = None
                if args.valgrind is not None:
                    harness.env = private_environment(runtime, empty_path=True)
                    profiler = Profiler.identify(harness, inputs.programs["valgrind"], cwd=runtime, timeout=args.timeout)
                    report["profiler"] = profiler.metadata()
                preparation = Preparation(harness, inputs, runtime, report, args.timeout,
                                          args.payload_bytes, args.retained_records)
                with profile.prepare_workload(preparation) as workload:
                    for trial in range(args.trials):
                        trial_row = {"order": order(trial), "backends": {}}
                        report["trials"].append(trial_row)
                        for implementation in trial_row["order"]:
                            row = {}
                            trial_row["backends"][implementation] = row
                            backend(harness, inputs, args, profile, workload, runtime, trial, implementation, row,
                                    profiler=profiler)
                        blocked = any("blocker" in row for row in trial_row["backends"].values())
                        if blocked:
                            break
                harness.check("configurations-unchanged", harness.configurations_unchanged())
        if blocked:
            raise UpstreamBlocked(MONITOR_BLOCKER)
        report["comparison"] = compare(report["trials"], args)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="statistics")
    parser.add_argument("--reference", type=Path, required=True, help="official C build-result.json")
    parser.add_argument("--rust-service-build", type=Path, required=True, help="Rust service build_actor.py receipt")
    parser.add_argument("--rust-client-build", type=Path, help="selected profile's public command build_actor.py receipt")
    parser.add_argument("--c-driver-build", type=Path, help="reuse the selected profile's C driver build receipt")
    parser.add_argument("--hyperfine", type=Path, help="optional Hyperfine executable for the CLI comparison")
    parser.add_argument("--valgrind", type=Path, help="measure the primary service's heap instead of native timing")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--operations", type=int, default=5_000, help="measured exchanges per load case")
    parser.add_argument("--warmup", type=int, default=200, help="warmup exchanges per load case")
    parser.add_argument("--concurrency", type=int, default=4, help="client count for the concurrent load")
    parser.add_argument("--payload-bytes", type=int, help="record or application payload size, where supported")
    parser.add_argument("--retained-records", type=int,
                        help="seed this many DATASTORE records and measure reopen plus keyed reads")
    parser.add_argument("--retention-rounds", type=int,
                        help=f"additional concurrent STATISTICS churn blocks with idle checkpoints "
                             f"(default: {DEFAULT_RETENTION_ROUNDS})")
    parser.add_argument("--timeout", type=float, default=30, help="seconds per startup, load, CLI phase or actor stop")
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05, help="seconds between resource samples")
    parser.add_argument("--cli-runs", type=int, default=30)
    parser.add_argument("--cli-warmup", type=int, default=3)
    args = parser.parse_args(argv)
    if (args.hyperfine is None) != (args.rust_client_build is None):
        parser.error("--hyperfine and --rust-client-build must be selected together")
    profile = PROFILES[args.profile]
    if args.c_driver_build is not None and profile.build_probe is None:
        parser.error("the selected profile does not use a C driver")
    if args.hyperfine is not None and profile.command is None:
        parser.error("the selected profile does not have a CLI comparison")
    if args.valgrind is not None and (sys.platform != "linux" or args.hyperfine is not None):
        parser.error("--valgrind requires Linux and a separate run from --hyperfine")
    if args.valgrind is not None and args.profile not in ("statistics", "datastore"):
        parser.error("--valgrind is supported for STATISTICS and DATASTORE")
    if (payload := profile.payload) is not None:
        if args.payload_bytes is None:
            args.payload_bytes = payload.default
        if not payload.minimum <= args.payload_bytes <= payload.maximum:
            parser.error(f"--payload-bytes must be in {payload.minimum}..{payload.maximum}")
    elif args.payload_bytes is not None:
        parser.error("the selected profile does not take --payload-bytes")
    if args.retained_records is not None:
        if args.profile != "datastore" or args.valgrind is not None:
            parser.error("--retained-records requires native DATASTORE timing")
        try:
            datastore_ipc.validate_retained_size(args.retained_records, args.payload_bytes)
        except ValueError as error:
            parser.error(str(error))
    if args.profile == CHURN_PROFILE:
        if args.retention_rounds is None:
            args.retention_rounds = DEFAULT_RETENTION_ROUNDS
        if not 2 <= args.retention_rounds <= MAX_RETENTION_ROUNDS:
            parser.error(f"--retention-rounds must be between 2 and {MAX_RETENTION_ROUNDS}")
    elif args.retention_rounds is not None:
        parser.error(f"--retention-rounds requires --profile {CHURN_PROFILE}")
    for name, minimum, maximum in (
            ("trials", 1, 12), ("concurrency", 2, profile.max_concurrency),
            ("operations", args.concurrency, MAX_OPERATIONS), ("warmup", 0, MAX_OPERATIONS),
            ("timeout", 1, MAX_TIMEOUT), ("idle_seconds", .1, 30), ("sample_interval", .02, 1),
            ("cli_runs", 2, 200), ("cli_warmup", 0, 30)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name.replace('_', '-')} must be between {minimum:g} and {maximum:g}")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
