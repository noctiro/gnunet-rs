#!/usr/bin/env python3
"""Verify bidirectional CORE traffic between two normal private C and Rust peers."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from core_daemons import wait_checkpoint
from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import UpstreamBlocked, comparison_case, comparison_main
from daemon_compare.identity import read_peer
from daemon_compare.inputs import ReferenceBuild, source_revision, verify_digests
from daemon_compare.network import require_private_network
from daemon_compare.peer_nodes import bounded_output, open_gate, read_hello, release_gate, start_c, start_rust, wait_until
from daemon_compare.peer_tcp_contract import directed_circuit, owned_listener, tcp_rows
from daemon_compare.peer_tcp_sockets import owned_sockets, read_table
from daemon_compare.peer_topology import CASES, RUST_TARGETS, SIDES, START_SECONDS, Transport, endpoint
from daemon_compare.peerstore_contract import MONITOR_BLOCKER, MONITOR_EXIT, affected_c_source
from daemon_compare.processes import Harness, artifact, private_environment
from daemon_compare.udp_sockets import capture as capture_udp
from linux_images import Images


EXCHANGE_SECONDS = 20


def tcp_observation(family, owners, match):
    table = read_table(family)
    sockets = {owner["row"]["name"]: owned_sockets(owner) for owner in owners}
    rows = tuple(tcp_rows(table.decode("ascii")))
    result = match(rows, *({inode for _, inode in fds} for fds in sockets.values()))
    return (result, table, sockets) if result is not None else None


def retain_tcp(harness, label, observation, owners):
    result, table, sockets = observation
    evidence = {"table": harness.retain_bytes(label + ".tcp", table), "owners": {}}
    for owner in owners:
        name = owner["row"]["name"]
        payload = json.dumps(sockets[name], separators=(",", ":")).encode("ascii")
        evidence["owners"][name] = {"pid": owner["process"].pid,
                                    "sockets": harness.retain_bytes(f"{label}-{name}.fds", payload)}
    return result, evidence


def observe_udp(harness, label, nodes, *, wait):
    family = nodes["c"].family
    owners = {side: (node.listener["process"], node.address) for side, node in nodes.items()}
    if wait:
        observation = wait_until(time.monotonic() + START_SECONDS, "original UDP sockets",
                                 lambda: capture_udp(family, owners), tuple(node.listener for node in nodes.values()))
    else:
        observation = capture_udp(family, owners)
        if observation is None:
            raise ValueError("original UDP bindings are absent after the exchange")
    evidence = {"table": harness.retain_bytes(label + ".udp", observation.table)}
    for phase, descriptors in (("before", observation.before), ("after", observation.after)):
        evidence[phase] = {side: harness.retain_bytes(
            f"{label}-{side}-{phase}.fds", json.dumps(rows, separators=(",", ":")).encode("ascii"))
            for side, rows in descriptors.items()}
    return observation.bindings, evidence


def capture_tcp_circuit(harness, row, nodes, dialer, listener, probes, deadline):
    src, dst = nodes[dialer], nodes[listener]
    owners = (src.listener, dst.listener)
    observation = wait_until(deadline, "original directed TCP connection", lambda: tcp_observation(
        src.family, owners, lambda rows, outgoing, accepted: directed_circuit(
            rows, outgoing, accepted, src.address[0], dst.address)), (*owners, *probes.values()))
    circuit, evidence = retain_tcp(harness, "circuit", observation, owners)
    row["circuit"], row["tcp_evidence"]["circuit"] = circuit, evidence
    harness.check("owned-directed-tcp-circuit", True, circuit)


def exchange(harness, row, nodes, hello, dialer, client, official):
    listener = "rust" if dialer == "c" else "c"
    deadline = time.monotonic() + EXCHANGE_SECONDS
    with ExitStack() as gates:
        probes, releases, ready, completed = {}, {}, {}, {}
        for side, role, other in (("c", "a", "rust"), ("rust", "b", "c")):
            node = nodes[side]
            local, remote = hello[side][0], hello[other][0]
            path = node.root / "core-gate"
            releases[side] = open_gate(gates, path)
            argv = [client, "-c", node.config, local, remote, role, path]
            if side == dialer:
                argv.append("dial")
            probes[side] = harness.start(f"{side}-core-probe", argv, env=node.env | official, one_shot=True)
            ready[side] = f"READY {local}\n".encode("ascii")
            completed[side] = ready[side] + f"PEER {remote} SEND_REPORTED RECEIVE_MATCHED\n".encode("ascii")

        for side in SIDES:
            wait_checkpoint(probes[side], ready[side], deadline)
            harness.capture_images(probes[side], "ready_images")
            harness.check(f"{side}-core-probe-ready", True)

        # Exactly one original signed HELLO input; the probes have installed
        # CORE receive handlers and only the chosen dialer requests a link.
        actor = nodes[dialer]
        imports = harness.command_logs("dialer-hello-import", actor.hello_argv("--import-hello"),
                                       env=actor.env, stdin=hello[listener][1],
                                       timeout=max(.01, deadline - time.monotonic()))
        if bounded_output(imports.stdout, 64) not in (b"HELLO imported.", b"HELLO imported.\n"):
            raise ValueError("normal HELLO CLI did not report the import")
        if actor.transport is Transport.TCP:
            release_gate(releases[dialer], b"S")
            capture_tcp_circuit(harness, row, nodes, dialer, listener, probes, deadline)
            release_gate(releases[listener], b"S")
        else:
            # The passive probe does not request a link. Its receive handler
            # is ready before the single explicit request on unconnected UDP.
            release_gate(releases[listener], b"S")
            release_gate(releases[dialer], b"S")

        for side in SIDES:
            wait_checkpoint(probes[side], completed[side], deadline)
            harness.check(f"{side}-core-probe-exchange", True)
        # C can print success even when STORE fails. The authenticated CORE
        # exchange in the single advertised transport corroborates the import.
        harness.check("dialer-imported-responder-hello", True,
                      {"source": listener, "destination": dialer, "hello": artifact(hello[listener][1], harness.output)})
        # Retire the receiver first while the dialer's preference is still live.
        for side in (listener, dialer):
            owner = probes[side]
            harness.capture_images(owner, "pre_stop_images")
            release_gate(releases[side], b"Q")
            try:
                code = owner["process"].wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                owner["row"]["timed_out"] = True
                raise
            harness.close_logs(owner)
            harness.check(f"{side}-core-probe-exit", code == 0 and
                          bounded_output(owner["out_path"], len(completed[side])) == completed[side], code)


def stop_peers(harness, nodes, *, affected):
    blocked = False
    for node in nodes:
        for actor, path in reversed(node.services):
            name = actor["row"]["name"]
            if affected and name == "c-peerstore":
                code = harness.finish(actor, expected=None, require_stop=True)
                if code == MONITOR_EXIT and not actor["row"].get("forced_kill"):
                    blocked = True
                    continue
                harness.check("c-peerstore-graceful-exit", code == 0 and not actor["row"].get("forced_kill"),
                              {"actual": code, "expected": 0})
            else:
                harness.finish(actor, expected=node.stop_status(actor), require_stop=True)
            if path is not None:
                harness.check(name + "-socket-removed", not os.path.lexists(path))
    return blocked


def compare(output, row, transport, family, dialer, reference, rust, programs, client, images, *, affected):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix=transport.runtime_prefix, dir="/tmp") as short:
        runtime = Path(short)
        row.update(runtime_root=str(runtime), owned_uid=os.geteuid())
        roots = {side: runtime / side for side in SIDES}
        for root in roots.values():
            root.mkdir(mode=0o700)
        environments = {side: private_environment(root, empty_path=True) for side, root in roots.items()}
        with Harness(output, {}, images, report=row) as harness:
            rust_node, rust_config, rust_identity, ready, rust_sockets = start_rust(
                harness, roots["rust"], output, family, rust, environments["rust"], transport=transport)
            c_node, c_config = start_c(harness, roots["c"], output, family, reference, programs, environments["c"],
                                        transport=transport, trace_transport=True)
            nodes = {"c": c_node, "rust": rust_node}
            row["configurations"] = {"c": c_config, "rust": rust_config}
            for node in nodes.values():
                for actor, _ in node.services:
                    harness.capture_images(actor, "ready_images")
            if transport is Transport.TCP:
                tcp = row["tcp_evidence"] = {}
                for side, node in nodes.items():
                    deadline = time.monotonic() + START_SECONDS
                    owners = (node.listener,)
                    observed = wait_until(deadline, f"{side} bound TCP listener", lambda: tcp_observation(
                        family, owners, lambda rows, fds: owned_listener(rows, fds, node.address)), owners)
                    label = f"{side}-listener"
                    inode, tcp[label] = retain_tcp(harness, label, observed, owners)
                    harness.check(node.listener["row"]["name"] + "-owns-tcp-listener", True,
                                  {"inode": inode, "address": endpoint(*node.address)})
            else:
                bindings, evidence = observe_udp(harness, "ready", nodes, wait=True)
                row["udp_bindings"], row["udp_evidence"] = bindings, {"ready": evidence}
                harness.check("owned-udp-bindings", True, bindings)
            c_identity = read_peer(harness, programs["pils-cli"], ["-c", c_node.config, "-L", "ERROR"], env=c_node.env)[1]
            harness.check("distinct-pils-identities", c_identity != rust_identity)
            hello = {side: read_hello(harness, nodes[side], expected)
                     for side, expected in (("c", c_identity), ("rust", rust_identity))}
            row["peers"] = {side: {"peer": hello[side][0], "hello": artifact(hello[side][1], output)}
                            for side in SIDES}
            exchange(harness, row, nodes, hello, dialer, client, reference.environment)
            if transport is Transport.UDP:
                after, row["udp_evidence"]["after_exchange"] = observe_udp(harness, "after-exchange", nodes, wait=False)
                harness.check("original-udp-bindings-retained", after == row["udp_bindings"], after)

            blocked = stop_peers(harness, (c_node, rust_node), affected=affected)
            harness.check("rust-node-clean-stop", not any(map(os.path.lexists, rust_sockets.values())) and
                          bounded_output(rust_node.listener["out_path"], 256) == ready + b"STOPPED\n")
            harness.check("configuration-unchanged", harness.configurations_unchanged())
    harness.check("runtime-removed", not os.path.lexists(runtime))
    return blocked


def run(args, report):
    import build_core_peer_client

    transport = Transport(args.comparison_profile.removeprefix("peer_"))
    report["network"] = require_private_network()
    report[f"{transport}_byteorder"] = sys.byteorder
    images = Images(args.output, with_argv=True) if args.capture_linux_images else None
    revision = source_revision()
    reference = ReferenceBuild.load(args.reference, transport.profile, expected_origin=args.expect_origin)
    rust = {role: getattr(args, role).resolve(strict=True) for role in RUST_TARGETS}
    logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    cargo = bind_build_logs(args.output, report, rust, RUST_TARGETS, logs)
    build_output = args.output / "c-core-peer-client"
    probe = build_core_peer_client.build(reference, build_output)
    receipt = build_output / "build-result.json"
    report["c_client_build"] = artifact(receipt, args.output)
    c = reference.executables | {"statistics": reference.statistics["service"]}
    inputs = reference.bind(args.output, report, {"c_core_peer_client": probe} | rust |
                            {"c_" + role.replace("-", "_"): path for role, path in c.items()})
    if inputs.revision != revision:
        raise ValueError("peer comparison source changed during preflight")
    peers = set()
    affected = transport in (Transport.TCP, Transport.UDP) and affected_c_source(report)
    for name in report["cases"]:
        family, dialer = CASES[name]
        with comparison_case(report["cases"], name, family=family, dialer=dialer) as row:
            blocked = compare(args.output / name, row, transport, family, dialer, reference, rust, c, probe, images,
                              affected=affected)
            seen = {actor["peer"] for actor in row["peers"].values()}
            if peers & seen:
                raise ValueError("cases reused a peer identity despite fresh state")
            peers.update(seen)
            if blocked:
                raise UpstreamBlocked(MONITOR_BLOCKER)
    inputs.verify()
    verify_digests(cargo | {receipt: report["c_client_build"]["sha256"]})


def add_options(parser):
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="retain mapped executable files for release verification")
    for role in RUST_TARGETS:
        parser.add_argument("--" + role.replace("_", "-") + "-build-log", type=Path, required=True,
                            help="Cargo JSON messages for this independently built program")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, Transport.TCP.profile, run, actors=("rust-node", "rust-hello"),
                                     add_options=add_options, select_cases=True,
                                     alternate_profiles=(Transport.UDP.profile,)))
