#!/usr/bin/env python3
"""Compare production ARM managers and clients through a checked service lifecycle."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from arm_activation import inherited_child, listener_holders, statistics_argv
from arm_daemons import (ArmHarness, RUST_TARGETS, observe_managed_child, observe_retirement,
                         observed_peer, owned_children, statistics_readback, statistics_status,
                         wait_for_manager_exit, write_config)
from build_actor import build
from cli import commands, exact_stdout, measure
from daemon_compare.processes import private_environment
from execution import recording
from group_resources import GroupSampler
from ipc_workload import MAX_TIMEOUT, remaining
from reporting import command_comparison, comparison, group_comparison, lifecycle_comparison, order
from statistics_storage_probe import COUNTER


PROFILE = "arm-lifecycle"
ON_DEMAND_PROFILE = "arm-on-demand"
REFERENCE_PROFILE = "arm"
POLL_INTERVAL = .001
LIST = "-a", "-I"
ACTIVATE = "-i", "statistics"
STOP = "-k", "statistics"
STAGES = {"activation": "activation_to_checked_operation_ns", "child_stop": "child_stop_ns",
          "child_restart": "child_restart_to_checked_operation_ns"}
ON_DEMAND_STAGES = {"first_activation": "first_activation_to_checked_operation_ns",
                    "restart_activation": "restart_activation_to_checked_operation_ns"}
RESTART_STARTUP = "restart_startup_to_checked_operation_ns"
RESTART_SHUTDOWN = "restart_graceful_stop_ns"


def build_actors(output, jobs):
    output.mkdir(parents=True, exist_ok=True)
    for role, (_, program, manifest) in RUST_TARGETS.items():
        args = argparse.Namespace(output=output / (role + ".json"), bin=program, jobs=jobs,
                                  no_default_features=False, features=())
        build(args, manifest=manifest)


def client_arguments(config, options):
    return ("-c", config, "-L", "ERROR", "-q", "-T", "5s", *options)


def measure_clients(harness, inputs, args, config, client_order):
    pairs = commands({side: inputs.programs[f"{side}_client"] for side in client_order},
                     client_arguments(config, LIST), inputs.reference.environment, client_order)
    return measure(harness, inputs.programs["hyperfine"], pairs,
                   exact_stdout(statistics_status(inputs.programs["c_statistics"], b"started")),
                   output=harness.output / "hyperfine.json", runs=args.cli_runs,
                   warmup=args.cli_warmup, timeout=args.timeout)


def timed(row, key, timeout, operation):
    deadline = time.monotonic() + timeout
    started = time.monotonic_ns()
    result = operation(deadline)
    row[key] = time.monotonic_ns() - started
    return result


def sampled(row, sampler, stage, metric, timeout, operation):
    sampler.begin(stage.replace("_", "-"))
    result = timed(row, metric, timeout, operation)
    row[stage + "_resources"] = sampler.end(endpoint_pss=True)
    return result


class ArmTrial:
    def __init__(self, harness, inputs, implementation, config, runtime):
        self.harness, self.config = harness, config
        self.arm, self.stats = runtime / "arm.sock", runtime / "statistics.sock"
        self.programs = inputs.programs
        self.manager = self.programs[f"{implementation}_service"]
        self.child = self.programs["c_statistics"]
        # Both managers spawn the same C child, which needs the staged loader
        # paths. GNUNET_BASE_CONFIG still selects the isolated defaults.
        self.env = harness.env | inputs.reference.environment

    def checked_command(self, name, deadline, argv, expected=b""):
        logs = self.harness.command_logs(name, argv, env=self.env, timeout=remaining(deadline))
        self.harness.check(name + "-stdout", exact_stdout(expected)(logs.stdout))

    def arm_command(self, name, deadline, options, expected=b""):
        self.checked_command(name, deadline, (self.programs["c_client"], *client_arguments(self.config, options)),
                             expected)

    def list_service(self, name, deadline, status):
        self.arm_command(name, deadline, LIST, statistics_status(self.child, status))

    def startup(self, name, deadline):
        process = self.harness.start(name, [self.manager, "-c", self.config, "-L", "ERROR"],
                                     env=self.env)["process"]
        peer = observed_peer(self.arm, process, timeout=remaining(deadline), poll_interval=POLL_INTERVAL)
        self.harness.check(name + "-listening", peer["pid"] == process.pid, peer)
        self.list_service(name + "-list-dormant", deadline, b"stopped")
        return process

    def shutdown(self, name, deadline, process, child):
        self.arm_command(name, deadline, ("-e",))
        status = wait_for_manager_exit(process, timeout=remaining(deadline), poll_interval=POLL_INTERVAL)
        self.harness.check(name + "-arm-exit", status.si_code == os.CLD_EXITED and status.si_status == 0,
                           {"code": status.si_code, "status": status.si_status})
        observe_retirement(self.harness, name, self.stats, *child, timeout=remaining(deadline))
        self.harness.check(name + "-arm-socket-removed", not os.path.lexists(self.arm))
        process.wait()


def explicit_lifecycle(case, row, inputs, args, client_order, children):
    process = timed(row, "startup_to_checked_operation_ns", args.timeout,
                    lambda deadline: case.startup("arm", deadline))

    def activate(name, deadline, *, initialize=False):
        case.arm_command(name, deadline, ACTIVATE)
        pid, pidfd, record = observe_managed_child(
            case.harness, name, case.stats, process, case.child, children,
            timeout=remaining(deadline), poll_interval=POLL_INTERVAL,
        )
        row["children"].append(record)
        case.list_service(name + "-list", deadline, b"started")
        statistics_readback(case.harness, name, case.stats, pid, row["statistics"], initialize=initialize,
                            timeout=remaining(deadline))
        return pidfd, record

    def stop_child(deadline):
        case.arm_command("stop", deadline, STOP)
        observe_retirement(case.harness, "stop", case.stats, *first, timeout=remaining(deadline))
        case.list_service("stop-list", deadline, b"finished")

    with GroupSampler({"arm": process}, args.sample_interval) as sampler:
        row["readiness_resources"] = sampler.readiness()
        row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
        first = sampled(row, sampler, "activation", STAGES["activation"], args.timeout,
                        lambda deadline: activate("start", deadline, initialize=True))
        sampled(row, sampler, "child_stop", STAGES["child_stop"], args.timeout, stop_child)
        restarted = sampled(row, sampler, "child_restart", STAGES["child_restart"], args.timeout,
                            lambda deadline: activate("restart", deadline))
        row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)
    row["cli"] = measure_clients(case.harness, inputs, args, case.config, client_order)
    timed(row, "graceful_stop_ns", args.timeout, lambda deadline: case.shutdown("shutdown", deadline, process, restarted))


def on_demand_lifecycle(case, row, args, children):
    value = f"{COUNTER[1]:16}\n".encode()

    def statistic(name, deadline, expected, *options):
        argv = statistics_argv(case.programs["c_statistics_client"], case.config, *options)
        case.checked_command(name, deadline, argv, expected)

    def generation(name, stage, *, first):
        startup = "startup_to_checked_operation_ns" if first else RESTART_STARTUP
        shutdown = "graceful_stop_ns" if first else RESTART_SHUTDOWN
        process = timed(row, startup, args.timeout, lambda deadline: case.startup(name + "-arm", deadline))
        trigger = name + "-trigger"
        with GroupSampler({"arm": process}, args.sample_interval) as sampler:
            if first:
                row["readiness_resources"] = sampler.readiness()
                row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
            # A probing connect would consume the workload. Read the kernel's
            # listener table immediately before triggering the first request.
            listener, holders = listener_holders(process, case.stats)
            case.harness.check(name + "-dormant-listener", not holders, {**listener, "children": holders})
            sampled(row, sampler, stage, ON_DEMAND_STAGES[stage], args.timeout,
                    lambda deadline: statistic(trigger, deadline, b"" if first else value, "-q"))
            # The `/proc` proof is outside the activation clock and confirms
            # that the actual child inherited the original dormant descriptor.
            pidfd, observed = inherited_child(process, case.stats, listener, case.child)
            children.append((trigger, pidfd))
            child = {"start": trigger, **observed, "executable": str(case.child)}
            row["children"].append(child)
            case.harness.check(name + "-inherited-listener", True, observed)
            deadline = time.monotonic() + args.timeout
            case.list_service(name + "-active-list", deadline, b"started")
            if first:
                statistic(name + "-set", deadline, b"", "-p", str(COUNTER[1]))
                statistic(name + "-get", deadline, value, "-q")
            else:
                row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)
        timed(row, shutdown, args.timeout,
              lambda deadline: case.shutdown(name + "-shutdown", deadline, process, (pidfd, child)))

    generation("initial", "first_activation", first=True)
    generation("restart", "restart_activation", first=False)


def backend(output, row, inputs, implementation, args, client_order):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-perf-arm-", dir="/tmp") as temporary:
        runtime = Path(temporary)
        program = inputs.programs
        config = output / "arm.conf"
        on_demand = args.profile == ON_DEMAND_PROFILE
        write_config(config, runtime, program["c_statistics"],
                     program["rust_helper"] if implementation == "rust" else None, on_demand=on_demand)
        harness = ArmHarness(output, private_environment(runtime, empty_path=True), report=row)
        case = ArmTrial(harness, inputs, implementation, config, runtime)
        row["configuration"] = harness.record_configuration(config)
        row["children"] = []
        with owned_children(harness) as children:
            if on_demand:
                on_demand_lifecycle(case, row, args, children)
            else:
                row["statistics"] = {}
                explicit_lifecycle(case, row, inputs, args, client_order, children)
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    harness.check("owned-runtime-removed", not os.path.lexists(runtime))


def summarize(trials, *, on_demand):
    stages = ON_DEMAND_STAGES if on_demand else STAGES
    elapsed_keys = ("startup_to_checked_operation_ns", *stages.values())
    if on_demand:
        elapsed_keys += (RESTART_STARTUP, RESTART_SHUTDOWN)
    result = {
        **lifecycle_comparison(trials),
        **{key: comparison(trials, lambda row: row[key]) for key in elapsed_keys},
        **{stage + "_resources": group_comparison(trials, lambda row: row[stage + "_resources"]) for stage in stages},
    }
    if not on_demand:
        result["cli"] = {f"on_{side}_service": command_comparison(
            [trial["backends"][side]["cli"]["results"] for trial in trials]
        ) for side in ("c", "rust")}
    return result


def run(args):
    output = args.output.absolute()
    on_demand = args.profile == ON_DEMAND_PROFILE
    settings = ("trials", "timeout", "idle_seconds", "sample_interval")
    if not on_demand:
        settings += ("cli_runs", "cli_warmup")
    report = {
        "schema": 2, "profile": args.profile, "platform": platform.platform(),
        "logical_cpus": os.cpu_count(), "settings": {name: getattr(args, name) for name in settings},
        "method": {"driver": "official C gnunet-arm", "child": "official C gnunet-service-statistics",
                   "activation": "official C gnunet-statistics GET" if on_demand else "explicit CLI start",
                   "resource_scope": ["arm"],
                   "poll_interval_seconds": POLL_INTERVAL},
        "trials": [],
    }
    with recording(output, report) as bind:
        if sys.platform != "linux":
            raise ValueError("ARM lifecycle requires Linux Unix peer credentials and pidfds")
        inputs = bind(args.reference, REFERENCE_PROFILE, targets=RUST_TARGETS,
                      receipts={role: args.rust_build_dir / (role + ".json") for role in RUST_TARGETS},
                      extra=None if on_demand else {"hyperfine": args.hyperfine.resolve(strict=True)},
                      statistics_client=on_demand)
        for index in range(args.trials):
            trial = {"order": order(index), "backends": {}}
            report["trials"].append(trial)
            for side in trial["order"]:
                directory = f"{index + 1}-{side}"
                row = trial["backends"][side] = {"path": directory}
                backend(output / directory, row, inputs, side, args, trial["order"])
        report["comparison"] = summarize(report["trials"], on_demand=on_demand)
    return int(report["status"] != "passed")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use build-actors --help to prepare Rust receipts.")
    parser.add_argument("--reference", type=Path, required=True, help="official --with-arm build receipt")
    parser.add_argument("--rust-build-dir", type=Path, required=True, help="directory created by build-actors")
    parser.add_argument("--profile", choices=(PROFILE, ON_DEMAND_PROFILE), default=PROFILE)
    parser.add_argument("--hyperfine", type=Path, help="Hyperfine 2.x executable; required for arm-lifecycle")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=45, help="seconds allowed per phase or Hyperfine invocation")
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05)
    parser.add_argument("--cli-runs", type=int, default=10)
    parser.add_argument("--cli-warmup", type=int, default=3)
    args = parser.parse_args(argv)
    if args.profile == PROFILE and args.hyperfine is None:
        parser.error("arm-lifecycle requires --hyperfine")
    for name, lower, upper in (
        ("trials", 1, 8), ("timeout", 1, MAX_TIMEOUT), ("idle_seconds", .1, 30),
        ("sample_interval", .02, 1), ("cli_runs", 2, 200), ("cli_warmup", 0, 30),
    ):
        if not lower <= getattr(args, name) <= upper:
            parser.error(f"--{name.replace('_', '-')} must be between {lower:g} and {upper:g}")
    return args


def main(argv):
    if argv[:1] != ["build-actors"]:
        return run(arguments(argv))
    parser = argparse.ArgumentParser(description="Build optimized Rust ARM actors and record their provenance.")
    parser.add_argument("--output", type=Path, required=True, help="directory for actor build receipts")
    parser.add_argument("--jobs", type=int)
    args = parser.parse_args(argv[1:])
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        build_actors(args.output, args.jobs)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
