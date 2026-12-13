#!/usr/bin/env python3
"""Compare direct and delegated local lookups on production GNS daemons."""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from typing import Callable

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from build_actor import build
from cli import commands, exact_stdout, measure
from daemon_compare.gns_delegation_contract import CHILDREN, LEAF
from daemon_compare.gns_local_contract import (
    REFERENCE_PROFILE, RESOLUTION_SERVICES, RUST_TARGETS, SERVICE_ORDER, ZONE, local_configuration_sections,
    namecache_database,
)
from daemon_compare.gns_query_output import MAX_LOOKUP_OUTPUT, lookup_answers
from daemon_compare.network import require_private_network
from daemon_compare.processes import Harness, private_environment
from daemon_compare.sqlite_witness import MAGIC, database_witness
from dht.node import Daemon
from execution import recording
from gns_daemons import read_bounded, require_delegation_records, stage_delegations, store_private, write_settings
from gns_ipc import Address, edkey_wire, require_missing, wait_for_publication, worker_factory
from group_resources import GroupSampler
from ipc_workload import MAX_CONCURRENCY, MAX_OPERATIONS, MAX_TIMEOUT, exercise, remaining
from reporting import command_comparison, comparison, ipc_load_comparison, lifecycle_comparison, order


DAEMONS = (("arm", "arm"), *SERVICE_ORDER, *RESOLUTION_SERVICES)
COMMANDS = ("identity-cli", "namestore-cli")
ACTORS = tuple("rust_" + role.replace("-", "_") for role, _ in DAEMONS) + (
    *("rust_" + role.replace("-", "_") for role in COMMANDS), "rust_helper",
)
SQLITE_ACTORS = ("rust_dht", "rust_namecache", "rust_namestore")
MAX_LABELS = 64
LOCAL = "gns-local"
DELEGATED = "gns-delegated"


@dataclass(frozen=True)
class LookupPlan:
    profile: str
    authority: dict
    prepare: Callable[[Harness, Callable], str]
    addresses: tuple[Address, ...]
    working_sets: dict[str, tuple[Address, ...]]
    cli_cases: dict[str, Address]
    missing: tuple[bytes, ...] = ()


def actor_roles(with_cli):
    return (*ACTORS, "rust_client") if with_cli else ACTORS


def build_actors(output, jobs, *, with_cli=False):
    output.mkdir(parents=True, exist_ok=True)
    for role in actor_roles(with_cli):
        target = RUST_TARGETS[role]
        features = ("sqlite",) if role in SQLITE_ACTORS else target.features
        args = argparse.Namespace(output=output / (role + ".json"), bin=target.program,
                                  jobs=jobs, no_default_features=bool(features), features=features)
        build(args, manifest=target.cargo_log_target[2])


def labels(count):
    bases = IPv4Address("192.0.2.1"), IPv6Address("2001:db8::1")
    return tuple(Address(f"bench-{index:03d}".encode("ascii"), bases[index % 2] + index // 2)
                 for index in range(count))


def local_plan(addresses):
    def prepare(_harness, command):
        command("create-zone", "identity-cli", "-C", ZONE)
        logs = command("read-zone", "identity-cli", "-d", "-e", ZONE, "-q")
        authority = read_bounded(logs.stdout, 59)
        edkey_wire(authority)
        for address in addresses:
            label = address.name.decode("ascii")
            store_private(command, "publish-" + label, ZONE, label, address.kind, str(address.value))
        return authority[:-1].decode("ascii")

    return LookupPlan(
        "gns-local-authority",
        {"record_types": ["A", "AAAA"],
         "startup_includes": "private fixture publication and checked lookup of all labels"},
        prepare, addresses, {"two_labels": addresses[:2], "rotating_labels": addresses},
        {address.kind: address for address in addresses[:2]},
    )


def delegated_plan():
    def prepare(harness, command):
        delegation = stage_delegations(harness, command)
        require_delegation_records(harness, command, delegation)
        return delegation.parent_key

    cli_cases = {child.kind: Address(f"{LEAF}.{child.label}".encode("ascii"), IPv4Address(child.address))
                 for child in CHILDREN}
    addresses = tuple(cli_cases.values())
    missing = tuple(f"absent.{child.label}".encode("ascii") for child in CHILDREN)
    return LookupPlan(
        DELEGATED,
        {"record_types": ["A"], "delegation_types": list(cli_cases), "delegation_hops": 1,
         "startup_includes": "private parent and child publication, then checked delegated hits and misses"},
        prepare, addresses, {**{kind.lower(): (address,) for kind, address in cli_cases.items()}, "mixed": addresses},
        cli_cases, missing,
    )


def answer_checks(expected):
    def official_answer(path):
        return lookup_answers(read_bounded(path, MAX_LOOKUP_OUTPUT), official_c=True) == expected

    return {"c": official_answer, "rust": exact_stdout(expected)}


def measure_clients(harness, inputs, args, service, authority, cases, client_order, results):
    programs = {side: inputs.programs[f"{side}_client"] for side in client_order}
    for case, address in cases.items():
        name = f"{address.name.decode('ascii')}.{authority}"
        pairs = commands(programs, ["-c", str(service), "-L", "ERROR", "--raw", "-T", "3 s",
                                   "-u", name, "-t", address.kind],
                         inputs.reference.environment, client_order)
        results[case] = measure(
            harness, inputs.programs["hyperfine"], pairs, answer_checks(f"{address.value}\n".encode("ascii")),
            output=harness.output / f"hyperfine-{case.lower()}.json",
            runs=args.cli_runs, warmup=args.cli_warmup, timeout=args.timeout,
        )


def backend(output, row, inputs, implementation, args, plan, client_order):
    output.mkdir(mode=0o700)
    with (tempfile.TemporaryDirectory(prefix="gn-perf-gns-", dir="/tmp") as temporary,
          Harness(output, {}, report=row) as harness, ExitStack() as lifetimes):
        runtime = Path(temporary)
        program = inputs.programs
        c_service = implementation == "c"
        harness.env = private_environment(runtime, empty_path=True)
        env = harness.env | inputs.reference.environment if c_service else harness.env
        sections = local_configuration_sections(runtime, c_service=c_service, rust_helper=program["rust_helper"])
        database = namecache_database(runtime)
        database.parent.mkdir(mode=0o700)
        service = write_settings(output / "service.conf", sections["service"])
        arm = write_settings(output / "arm.conf", sections["arm"])
        row["configurations"] = {key: harness.record_configuration(path)
                                 for key, path in (("service", service), ("arm", arm))}

        def binary(role):
            suffix = role if c_service else role.replace("-", "_")
            return program[f"{implementation}_{suffix}"]

        def start(role, socket_name):
            socket = Path(sections["service"][socket_name]["UNIXPATH"])
            daemon = Daemon(harness, binary(role), arm if role == "arm" else service, socket, env)
            return lifetimes.enter_context(daemon.running(socket_name, capture=False))["process"]

        def command(name, role, *argv):
            return harness.command_logs(name, [binary(role), "-c", service, "-L", "ERROR", *argv],
                                        env=env, timeout=remaining(deadline))

        started = time.monotonic_ns()
        deadline = time.monotonic() + args.timeout
        processes = {name: start(role, name) for role, name in (("arm", "arm"), *SERVICE_ORDER)}
        authority = plan.prepare(harness, command)
        zone = edkey_wire(authority.encode("ascii") + b"\n")
        for role, name in RESOLUTION_SERVICES:
            processes[name] = start(role, name)
        endpoint = Path(sections["service"]["gns"]["UNIXPATH"])
        wait_for_publication(endpoint, zone, plan.addresses, deadline)
        if plan.missing:
            require_missing(endpoint, zone, plan.missing, deadline)
            harness.check("delegated-cache-lookup", True, {
                "hits": [address.name.decode("ascii") for address in plan.addresses],
                "misses": [name.decode("ascii") for name in plan.missing],
            })
        row["startup_to_checked_operation_ns"] = time.monotonic_ns() - started
        with database_witness(database) as witness:
            harness.check("namecache-sqlite-storage", witness["header"] == MAGIC.hex(), witness)

        row["working_sets"] = results = {}
        with GroupSampler(processes, args.sample_interval) as sampler:
            row["readiness_resources"] = sampler.readiness()
            row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
            for name, work in plan.working_sets.items():
                loads = {}
                results[name] = {"load": loads}
                for clients in (1, args.concurrency):
                    loads[str(clients)] = result = {}
                    result.update(exercise(
                        endpoint, make_exchange=worker_factory(zone, work),
                        warmup=args.warmup, operations=args.operations, concurrency=clients,
                        timeout=args.timeout, measurement=lambda: sampler.measure(result, "load"),
                    ))
            row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)

        if args.hyperfine is not None:
            row["cli"] = cli = {}
            measure_clients(harness, inputs, args, service, authority, plan.cli_cases, client_order, cli)

        started = time.monotonic_ns()
        lifetimes.close()
        row["graceful_stop_ns"] = time.monotonic_ns() - started
        harness.check("configuration-unchanged", harness.configurations_unchanged())


def summarize(trials, args, plan):
    result = {
        "startup_to_checked_operation_ns": comparison(trials, lambda row: row["startup_to_checked_operation_ns"]),
        **lifecycle_comparison(trials),
        "working_sets": {name: {"load": {
            str(clients): ipc_load_comparison(trials, lambda row: row["working_sets"][name]["load"][str(clients)])
            for clients in (1, args.concurrency)
        }} for name in plan.working_sets},
    }
    if args.hyperfine is not None:
        result["cli"] = {
            f"on_{side}_service": {
                case: command_comparison(
                    [trial["backends"][side]["cli"][case]["results"] for trial in trials]
                ) for case in plan.cli_cases
            } for side in ("c", "rust")
        }
    return result


def run(args):
    output = args.output.absolute()
    plan = delegated_plan() if args.profile == DELEGATED else local_plan(labels(args.labels))
    with_cli = args.hyperfine is not None
    report = {
        "schema": 2, "profile": plan.profile, "platform": platform.platform(),
        "logical_cpus": os.cpu_count(), "trials": [],
        "settings": {name: getattr(args, name) for name in (
            "trials", "operations", "warmup", "concurrency", "timeout", "idle_seconds", "sample_interval",
        )},
        "authority": {"key_type": "EDKEY", "local_policy": "NO_DHT", **plan.authority,
                      "working_sets": {name: len(work) for name, work in plan.working_sets.items()}},
        "process_roles": [name for _, name in DAEMONS],
    }
    if args.profile == LOCAL:
        report["settings"]["labels"] = args.labels
    if with_cli:
        report["settings"].update(cli_record_types=list(plan.cli_cases),
                                  cli_runs=args.cli_runs, cli_warmup=args.cli_warmup)
    with recording(output, report) as bind:
        if sys.platform != "linux":
            raise ValueError("the local GNS profiles require the private Linux loopback namespace")
        report["network"] = require_private_network()
        roles = actor_roles(with_cli)
        extra = {"hyperfine": args.hyperfine.resolve(strict=True)} if with_cli else {}
        inputs = bind(args.reference, REFERENCE_PROFILE,
                      targets={role: RUST_TARGETS[role].cargo_log_target for role in roles},
                      receipts={role: args.rust_build_dir / (role + ".json") for role in roles},
                      extra=extra)
        for index in range(args.trials):
            trial = {"order": order(index), "backends": {}}
            report["trials"].append(trial)
            for side in trial["order"]:
                directory = f"{index + 1}-{side}"
                row = trial["backends"][side] = {"path": directory}
                backend(output / directory, row, inputs, side, args, plan, trial["order"])
        if require_private_network() != report["network"]:
            raise ValueError("private network namespace changed during the GNS comparison")
        report["comparison"] = summarize(report["trials"], args, plan)
    return int(report["status"] != "passed")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use build-actors --help to prepare Rust receipts.")
    parser.add_argument("--reference", type=Path, required=True, help="official --with-gns build receipt")
    parser.add_argument("--rust-build-dir", type=Path, required=True, help="directory created by build-actors")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--profile", choices=(LOCAL, DELEGATED), default=LOCAL)
    parser.add_argument("--labels", type=int, help="private address labels in the local rotating set (default: 16)")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--operations", type=int, default=2_000)
    parser.add_argument("--warmup", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05)
    parser.add_argument("--hyperfine", type=Path, help="optional Hyperfine executable for the CLI comparison")
    parser.add_argument("--cli-runs", type=int, default=10)
    parser.add_argument("--cli-warmup", type=int, default=3)
    args = parser.parse_args(argv)
    for name, lower, upper in (
        ("trials", 1, 8), ("operations", args.concurrency, MAX_OPERATIONS),
        ("warmup", 0, MAX_OPERATIONS), ("concurrency", 2, MAX_CONCURRENCY), ("timeout", 1, MAX_TIMEOUT),
        ("idle_seconds", .1, 30), ("sample_interval", .02, 1), ("cli_runs", 2, 200), ("cli_warmup", 0, 30),
    ):
        if not lower <= getattr(args, name) <= upper:
            parser.error(f"--{name.replace('_', '-')} must be between {lower:g} and {upper:g}")
    if args.profile == LOCAL:
        if args.labels is None:
            args.labels = 16
        if args.labels % 2 != 0 or not 4 <= args.labels <= MAX_LABELS:
            parser.error(f"--labels must be even and between 4 and {MAX_LABELS}")
    elif args.labels is not None:
        parser.error("--labels is only used by --profile gns-local")
    return args


def main(argv):
    if argv[:1] != ["build-actors"]:
        return run(arguments(argv))
    parser = argparse.ArgumentParser(description="Build release actors for the local GNS benchmark.")
    parser.add_argument("--output", type=Path, required=True, help="directory for actor build receipts")
    parser.add_argument("--jobs", type=int)
    parser.add_argument("--with-cli", action="store_true", help="also build the gnunet-gns command")
    args = parser.parse_args(argv[1:])
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        build_actors(args.output, args.jobs, with_cli=args.with_cli)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
