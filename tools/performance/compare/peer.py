#!/usr/bin/env python3
"""Compare C and Rust GNUnet peer pairs over private IPv4 and IPv6 TCP, UDP or raw QUIC."""
import argparse
from contextlib import nullcontext
from dataclasses import asdict
from functools import partial
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from build_core_traffic import PROBES as CORE_DRIVERS
from daemon_compare.identity import read_peer
from daemon_compare.network import require_private_network
from daemon_compare.peer_credentials import prepare_quic_credentials
from daemon_compare.peer_nodes import bounded_output, read_hello, start_c, start_rust, wait_until
from daemon_compare.peer_topology import C_START_ORDER, RUST_SOCKETS, RUST_TARGETS, SIDES, START_SECONDS, Transport
from daemon_compare.processes import artifact, private_environment
import dhat
from execution import UpstreamBlocked, failure_message, recording
from group_resources import GroupSampler
from ipc_workload import MAX_OPERATIONS, MAX_TIMEOUT, STARTUP_RETRY_SECONDS
from loopback_counters import NETWORK_SCOPE, OVERHEAD, TCP_RETRANSMITS, network_metrics
from native_probe import PACED_COUNTS, PACED_SHARES, PacedLoad
from peer_contract import DEFAULT_TRIALS, DEFAULT_WARMUP, Mode, ProbeBudget, ROLES, batch_size, paced_completion
from peer_pairings import MIXED_DEPLOYMENTS, RECEIVER_COMPARISON, SENDER_SECTIONS
from peer_workload import exercise, observe_ready
from reporting import TIMING_METRICS, comparison, group_comparison, lifecycle_comparison, order
from retirement import MONITOR_BLOCKER, PerformanceHarness, Retirement


# Leave room for CORE and TRANSPORT framing below both peers' advertised queue MTUs.
PAYLOAD_LIMITS = {Transport.TCP: 8192, Transport.UDP: 1024, Transport.QUIC: 512}


def deployment_order(index, *, mixed):
    if not mixed:
        return order(index)
    # Keep both deployments for a sender adjacent. Reverse the next trial's
    # order, then start with the other receiver in the following trial pair.
    return tuple(f"{sender}_to_{receiver}" for sender in order(index)
                 for receiver in order(index + index // 2))


def pair_trial(output, row, deployment, family, args, reference, rust, driver, valgrind):
    row["pending_phase"] = "startup"
    output.mkdir(mode=0o700)
    with (tempfile.TemporaryDirectory(prefix="gn-perf-", dir="/tmp") as directory,
          PerformanceHarness(output, {}, report=row) as harness):
        pair, rust_lifecycle = [], []
        runtime = Path(directory)
        heap = None
        if valgrind is not None:
            profiler = dhat.Profiler.identify(harness, valgrind, cwd=runtime, timeout=args.timeout)
            heap = dhat.ActorProfiles(profiler, harness)
            row["dhat"] = {**profiler.metadata(), "actors": {}}
        participants = reference.executables | {"statistics": reference.statistics["service"]}
        identities = {}
        configurations = {}
        ready_times = {}
        timing = heap is None and not (args.diagnose or args.mode is Mode.UNCORKED)
        sockets_at_ready = {}
        if args.transport is Transport.QUIC:
            row["tls_fixtures"] = {}
        nodes = []
        for label, side in zip(ROLES, deployment, strict=True):
            root = runtime / label
            root.mkdir(mode=0o700)
            env = private_environment(root, empty_path=True)
            if args.transport is Transport.QUIC:
                row["tls_fixtures"][label] = prepare_quic_credentials(harness, root, output, label, env)
            nodes.append((label, side, root, env))
        for label, side, root, env in nodes:
            started = time.monotonic_ns()
            startup = {"label": label, "transport": args.transport, "readiness_interval": STARTUP_RETRY_SECONDS}
            startup["start_actor"] = partial(harness.start if heap is None else heap.start, cwd=root)
            if side == "c":
                if args.transport in (Transport.TCP, Transport.UDP):
                    startup["peerstore_ready"] = harness.ready_peerstore
                node, conf = start_c(harness, root, output, family, reference, participants, env, **startup)
            else:
                node, conf, identity, ready, sockets = start_rust(harness, root, output, family, rust, env, **startup)
                identities[label] = identity
                rust_lifecycle.append((node.listener, ready, sockets))
            sockets_at_ready[label] = wait_until(
                time.monotonic() + START_SECONDS, f"{label} owned {args.transport.upper()} endpoint",
                lambda: observe_ready(label, node), (node.listener,), interval=STARTUP_RETRY_SECONDS)
            if timing:
                ready_times[label] = time.monotonic_ns() - started
            configurations[label] = conf
            pair.append(node)
        row["configurations"] = configurations
        if timing:
            row["deployment_to_ready_ns"] = ready_times
        if args.transport.datagram:
            row["udp_bindings_at_ready"] = sockets_at_ready

        processes = {actor["row"]["name"]: actor["process"] for node in pair for actor, _ in node.services}
        resource_sampling = GroupSampler(processes, args.sample_interval) if timing else nullcontext()
        with resource_sampling as sampler:
            if sampler is not None:
                row["readiness_resources"] = sampler.readiness()
                row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)

            peers = []
            for label, node in zip(ROLES, pair, strict=True):
                if node.side == "c":
                    _, identities[label] = read_peer(harness, participants["pils-cli"], ["-c", node.config], env=node.env)
                peers.append(read_hello(harness, node, identities[label], label=label))
            if peers[0][0] == peers[1][0]:
                raise ValueError("peer pair must have distinct identities")
            row["peers"] = {label: {"peer": peer, "hello": artifact(path, output)}
                            for label, (peer, path) in zip(ROLES, peers, strict=True)}
            driver_env = reference.environment | {"GNUNET_CORE_TRAFFIC_BATCH": str(args.batch)}
            if args.diagnose:
                driver_env = driver_env | {"GNUNET_CORE_TRAFFIC_DIAGNOSE": "1"}
            exercise(harness, pair, peers, driver, driver_env, args, sampler, row)
            row["pending_phase"] = "postload"
            if sampler is not None:
                row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)

        row["pending_phase"] = "retirement"
        retirement = [(node, actor, path) for node in reversed(pair) for actor, path in reversed(node.services)]
        monitors = [actor for node, actor, _ in retirement
                    if node.side == "c" and args.transport in (Transport.TCP, Transport.UDP)
                    and actor["row"]["name"] in ("sender-peerstore", "receiver-peerstore")]
        shutdown = Retirement(harness, reference, monitors)
        started = time.monotonic_ns()
        for node, actor, _ in retirement:
            stop_options = {"timeout": args.timeout} if heap is not None else {}
            shutdown.finish(actor, expected=node.stop_status(actor), **stop_options)
        if shutdown.blocked:
            row.update(blocker=MONITOR_BLOCKER, blocked_actors=shutdown.blocked)
        elif timing:
            row["graceful_stop_ns"] = time.monotonic_ns() - started
        elif heap is not None:
            profiles = row["dhat"]["actors"]
            for node, actor, _ in retirement:
                profiles[actor["row"]["name"]] = heap.collect(actor, expected=node.stop_status(actor))
            row["dhat"]["totals"] = dhat.group_totals(profiles)
        for _, actor, path in retirement:
            if path is not None and actor["row"]["name"] not in shutdown.blocked:
                harness.check(actor["row"]["name"] + "-socket-removed", not os.path.lexists(path))
        for actor, ready, sockets in rust_lifecycle:
            harness.check(actor["row"]["name"] + "-clean-stop", not any(map(os.path.lexists, sockets.values())) and
                          bounded_output(actor["out_path"], 256) == ready + b"STOPPED\n")
        harness.check("configurations-unchanged", harness.configurations_unchanged())
    del row["pending_phase"]


def summary(trials, transport, *, paced=False):
    network = network_metrics(tcp=transport is Transport.TCP)
    traffic = (*TIMING_METRICS, "verified_payload_bytes_per_second", "sender_cpu_ns", "receiver_cpu_ns")
    if paced:
        traffic += (*PACED_COUNTS, "operations", "on_time_operations", "on_time_operations_per_second", *PACED_SHARES)
    return {
        "deployment_to_ready_ns": {role: comparison(trials, lambda row: row["deployment_to_ready_ns"][role])
                                   for role in ROLES},
        "connect_to_core_ns": comparison(trials, lambda row: row["connect_to_core_ns"]),
        "connection_resources": group_comparison(trials, lambda row: row["connection_resources"]),
        "connection_network": {metric: comparison(trials, lambda row: row["connection_network"][metric])
                               for metric in network},
        "traffic": {metric: comparison(trials, lambda row: row["traffic"][metric]) for metric in traffic},
        **lifecycle_comparison(trials),
        "traffic_resources": group_comparison(trials, lambda row: row["traffic_resources"],
                                              completed=lambda row: row["traffic"]["operations"]),
        "traffic_network": {metric: comparison(trials, lambda row: row["traffic_network"][metric])
                            for metric in (*network, OVERHEAD)},
    }


def allocation_summary(trials):
    return {"allocations": {metric: comparison(trials, lambda row: row["dhat"]["totals"][metric])
                            for metric in dhat.GROUP_METRICS}}


def mixed_summary(trials, transport):
    # Equivalent trials hold sender and explicit dialer fixed. The existing C
    # and Rust metric slots then refer precisely to the receiver implementation.
    return {section: summary([
        {"backends": {receiver: trial["backends"][f"{sender}_to_{receiver}"] for receiver in SIDES}}
        for trial in trials
    ], transport) for sender, section in SENDER_SECTIONS.items()}


def run_family(output, family, family_row, args, inputs, rust, seen):
    trials = family_row["trials"]
    mixed = args.mode is Mode.MIXED
    deployments = args.mode.deployments
    for trial in range(args.trials):
        sequence = ("rust",) if args.mode is Mode.UNCORKED else deployment_order(trial, mixed=mixed)
        trial_row = {"order": sequence, "backends": {}}
        trials.append(trial_row)
        for topology in trial_row["order"]:
            name = f"ipv{family}-{trial + 1}-{topology}"
            row = {"path": name}
            trial_row["backends"][topology] = row
            try:
                pair_trial(output / name, row, deployments[topology], family, args, inputs.reference, rust,
                           inputs.programs["driver"], inputs.programs.get("valgrind"))
                peers = {actor["peer"] for actor in row["peers"].values()}
                if seen & peers:
                    raise ValueError("a trial reused a peer identity")
                seen.update(peers)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                # The next family needs a clean environment and ownership of
                # the run must stay canceled after an interruption.
                if isinstance(error, InterruptedError) or row.get("cleanup_errors"):
                    raise
                row["failure"] = failure_message(error)
                family_row.setdefault("failure", row["failure"])
                print(f"{output.name}/{name}: {row['failure']}", file=sys.stderr)
        if "failure" in family_row:
            return
        if any("blocker" in row for row in trial_row["backends"].values()):
            family_row.update(status="blocked", blocker=MONITOR_BLOCKER)
            return
    if args.diagnose or args.mode is Mode.UNCORKED:
        family_row["status"] = "passed"
        return
    if args.mode is Mode.HEAP:
        compared = allocation_summary(trials)
    elif mixed:
        compared = mixed_summary(trials, args.transport)
    else:
        compared = summary(trials, args.transport, paced=args.pace is not None)
    family_row.update(comparison=compared, status="passed")


def run(args):
    output = args.output.absolute()
    selected = (4, 6) if args.family == "both" else (int(args.family),)
    families = {f"ipv{family}": {"status": "not-run", "trials": []} for family in selected}
    network_scope = dict(NETWORK_SCOPE)
    if args.transport.datagram:
        del network_scope[TCP_RETRANSMITS]
    report = {"schema": 1, "profile": args.mode.profile(args.transport),
              "platform": platform.platform(), "logical_cpus": os.cpu_count(), "families": families,
              "deployment": {
                  "c": {"process_roles_per_peer": C_START_ORDER},
                  "rust": {"process_roles_per_peer": ("gnunet-node",), "ipc_services_per_peer": RUST_SOCKETS},
              },
              "settings": {name: getattr(args, name) for name in (
                  "transport", "family", "trials", "operations", "window", "payload_bytes", "warmup", "timeout")}}
    if args.mode is Mode.MIXED:
        report["comparison_basis"] = RECEIVER_COMPARISON
        report["pairings"] = {name: {"sender": sender, "receiver": receiver, "dialer": "sender"}
                              for name, (sender, receiver) in MIXED_DEPLOYMENTS.items()}
    if args.mode is Mode.UNCORKED:
        report["check_only"] = True
        del report["deployment"]["c"]
    elif args.diagnose:
        report["profile"] += "-diagnostic"
        report["diagnostic"] = True
    elif args.mode is not Mode.HEAP:
        report["network_counter_scope"] = network_scope
        report["probe_cpu_scope"] = {"sender": "measurement gate through final verified ACK",
                                     "receiver": "first measured DATA through final ACK CORE handoff",
                                     "included_in_service_group": False}
        report["settings"].update(idle_seconds=args.idle_seconds, sample_interval=args.sample_interval)
        if args.pace is not None:
            report["probe_cpu_scope"]["receiver"] = "first measured DATA or completion marker through marker ACK CORE handoff"
    else:
        report["allocation_scope"] = {"deployment": "both peers' launched services from launch to exit"}
    if args.pace is not None:
        report["settings"].update(asdict(args.pace), paced_completion=paced_completion(args.batch))
    report["settings"]["core_batch"] = args.batch
    report["settings"]["startup_retry_seconds"] = STARTUP_RETRY_SECONDS
    report["settings"]["phase_timeouts_seconds"] = asdict(ProbeBudget.for_timeout(args.timeout))
    with recording(output, report, complete=lambda: all(row["status"] == "passed" for row in families.values())) as bind:
        report["network"] = require_private_network()
        inputs = bind(args.reference, args.transport.profile, targets=RUST_TARGETS,
                      receipts={"rust_node": args.rust_node_build, "rust_hello": args.rust_hello_build},
                      extra={"valgrind": args.valgrind.resolve(strict=True)} if args.valgrind is not None else None,
                      build_probe=CORE_DRIVERS[args.transport.profile], driver_build=args.c_driver_build)
        rust = {role: inputs.programs[role] for role in RUST_TARGETS}

        seen = set()
        for family in selected:
            family_row = families[f"ipv{family}"]
            family_row["status"] = "failed"
            run_family(output, family, family_row, args, inputs, rust, seen)
        statuses = {row["status"] for row in families.values()}
        if "blocked" in statuses and statuses <= {"blocked", "passed"}:
            raise UpstreamBlocked(MONITOR_BLOCKER)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True,
                        help="matching official --with-peer-{tcp,udp,quic} build receipt")
    parser.add_argument("--rust-node-build", type=Path, required=True, help="gnunet-node build_actor.py receipt")
    parser.add_argument("--rust-hello-build", type=Path, required=True, help="gnunet-hello build_actor.py receipt")
    parser.add_argument("--c-driver-build", type=Path, help="reuse a CORE traffic driver build receipt")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--transport", choices=tuple(Transport), type=Transport, default=Transport.TCP)
    parser.add_argument("--pairing", choices=("homogeneous", "mixed"), default="homogeneous",
                        help="mixed compares receiver implementations with the sender and dialer held fixed")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--valgrind", type=Path, help="measure all peer services' heap instead of native timing (Linux)")
    mode.add_argument("--diagnose", action="store_true", help="trace local CORE handoffs without comparing performance")
    mode.add_argument("--check-rust-uncorked", action="store_true",
                      help="verify one uncorked Rust-to-Rust throughput trial per address family without ratios")
    parser.add_argument("--family", choices=("4", "6", "both"), default="both")
    parser.add_argument("--trials", type=int)
    parser.add_argument("--operations", type=int, default=12_000,
                        help="payloads per timed window (scheduled offers in paced mode)")
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="verified payloads before timing")
    parser.add_argument("--window", type=int, default=16, help="maximum outstanding payloads (1 for request/ack latency)")
    parser.add_argument("--cork", choices=("off", "bounded"), default="off",
                        help="allow CORE to combine adjacent application messages within a window")
    parser.add_argument("--offer-rate", type=int, help="pace load at this many offers/second without catch-up bursts")
    parser.add_argument("--ack-deadline-ms", type=int, help="paced ACK latency budget (default: 100 ms)")
    parser.add_argument("--drain-timeout-ms", type=int, help="paced ACK and completion-marker drain bound (default: 2000 ms)")
    parser.add_argument("--payload-bytes", type=int, help="DATA bytes, including sequence (1024; raw QUIC: 512)")
    parser.add_argument("--timeout", type=int, default=90,
                        help="seconds per phase (setup capped at 30 s, warmup at 90 s; traffic includes driver exit)")
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05)
    args = parser.parse_args(argv)
    if args.trials is None:
        args.trials = 1 if args.check_rust_uncorked else DEFAULT_TRIALS
    if args.check_rust_uncorked and (args.pairing != "homogeneous" or args.cork != "off" or args.window <= 1
                                    or args.offer_rate is not None or args.trials != 1 or args.family != "both"
                                    or args.transport not in (Transport.TCP, Transport.UDP)):
        parser.error("--check-rust-uncorked requires a single dual-stack uncorked TCP or UDP throughput trial")
    args.pace = None
    if args.pairing == "mixed" and (args.valgrind is not None or args.offer_rate is not None):
        parser.error("mixed pairing requires native timing without paced offers")
    if args.valgrind is not None and sys.platform != "linux":
        parser.error("--valgrind requires Linux")
    if args.offer_rate is not None:
        if args.valgrind is not None:
            parser.error("--offer-rate requires native timing")
        try:
            args.pace = PacedLoad(args.offer_rate, 100 if args.ack_deadline_ms is None else args.ack_deadline_ms,
                                  2000 if args.drain_timeout_ms is None else args.drain_timeout_ms)
        except ValueError as error:
            parser.error(str(error))
    elif args.ack_deadline_ms is not None or args.drain_timeout_ms is not None:
        parser.error("--ack-deadline-ms and --drain-timeout-ms require --offer-rate")
    payload_limit = PAYLOAD_LIMITS[args.transport]
    if args.payload_bytes is None:
        args.payload_bytes = min(1024, payload_limit)
    for name, minimum, maximum in (
            ("trials", 1, 8), ("window", 1, 32), ("payload_bytes", 8, payload_limit),
            ("operations", args.window if args.pace is None else 1, MAX_OPERATIONS),
            ("warmup", 0, MAX_OPERATIONS), ("timeout", 1, MAX_TIMEOUT), ("idle_seconds", .1, 30),
            ("sample_interval", .02, 1)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name.replace('_', '-')} must be between {minimum:g} and {maximum:g}")
    if args.pace is not None and args.pace.drain_deadline_ns(args.operations) >= args.timeout * 10**9:
        parser.error("the paced offer window and ACK drain must fit within --timeout")
    if args.check_rust_uncorked:
        args.mode = Mode.UNCORKED
    elif args.valgrind is not None:
        args.mode = Mode.HEAP
    elif args.pairing == "mixed":
        args.mode = Mode.MIXED
    else:
        args.mode = Mode.PAIRED
    args.batch = batch_size(args.transport, args.window, args.payload_bytes, args.cork)
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
