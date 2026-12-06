#!/usr/bin/env python3
"""Compare local DHT clients and two IP-connected DHT peers in a private Linux network."""

from contextlib import ExitStack
from pathlib import Path

from daemon_compare.build_logs import bind_build_logs
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.dht_contract import C_IPV4_PORT, DHT_SQLITE_CASES, RUST_TARGETS, CacheMode
from daemon_compare.dht_observations import PEER_DIRECTIONS, PEER_PORTS
from daemon_compare.inputs import ReferenceBuild, verify_digests
from daemon_compare.network import require_private_network
from daemon_compare.profiles import DHT_PEERS
from dht.images import qualify_images
from dht.node import Programs, node_session, running_node
from dht.operations import local_operations, peer_operations, peer_lookup_after_restart
from dht.sqlite import compare_sqlite
from linux_images import Images
from reference.build_targets import OPTIONAL_ACTORS

ROLES = tuple(OPTIONAL_ACTORS["dht"].executables)


def compare_peers(output, row, rust, official, *, images=None):
    output.mkdir(mode=0o700)
    nodes, transfers = row["nodes"], row["transfers"]
    # Keep the two UDP endpoints stable when restarting only the querying DHT.
    with ExitStack() as nodes_stack:
        sessions, processes = {}, {}
        for side, (clients, services) in {"c": (rust, official), "rust": (official, rust)}.items():
            session = nodes_stack.enter_context(node_session(output / side, nodes[side], clients, services,
                                                             port=PEER_PORTS[side], images=images))
            sessions[side] = session
        for side, session in sessions.items():
            processes[side] = nodes_stack.enter_context(ExitStack())
            processes[side].enter_context(session.dht.running("dht"))
        c, rs = (sessions[side].node for side in ("c", "rust"))
        peer_operations(c, rs)
        for direction, (source, destination) in PEER_DIRECTIONS.items():
            publisher, requester = sessions[source], sessions[destination]
            process = processes[destination]

            def restart_requester():
                process.close()
                process.enter_context(requester.dht.running("dht-restarted"))

            transfers[direction] = peer_lookup_after_restart(
                c, rs, publisher.node, requester.node, restart_requester,
            )


def run(args, report):
    rust_binaries = {role: getattr(args, "rust_" + role).resolve(strict=True) for role in ROLES}
    rust_actors = {"rust_" + role: binary for role, binary in rust_binaries.items()}
    rust_logs = {role: getattr(args, role + "_build_log") for role in RUST_TARGETS}
    supplied = {role for role, path in rust_logs.items() if path is not None}
    required = set(rust_actors) if args.capture_linux_images else set()
    if supplied != required:
        raise ValueError("DHT image capture requires all six normal Rust build logs")
    if args.capture_linux_images and not ({DHT_PEERS, *DHT_SQLITE_CASES} & report["cases"].keys()):
        raise ValueError("DHT image capture requires a direct peer or SQLite case")
    report["network"] = require_private_network()
    reference = ReferenceBuild.load(args.reference, "dht", expected_origin=args.expect_origin)
    rust = Programs(rust_binaries, {})
    official = Programs({**reference.executables, "statistics": reference.statistics["service"]}, reference.environment)
    participants = {**rust_actors, **{"c_" + role: binary for role, binary in official.binaries.items()}}
    inputs = reference.bind(args.output, report, participants)
    build_digests = bind_build_logs(args.output, report, rust_actors, RUST_TARGETS, rust_logs) if supplied else {}
    images = Images(args.output, with_argv=True) if supplied else None
    # The fresh network namespace owns the comparison ports. C requires an
    # explicit port; single-node Rust cases can request an ephemeral one.
    actors = {"C-to-Rust": (official, rust, 0), "Rust-to-C": (rust, official, C_IPV4_PORT)}
    for case in report["cases"]:
        output = args.output / case
        if case == DHT_PEERS:
            with comparison_case(report["cases"], case, nodes={"c": {}, "rust": {}}, transfers={}) as row:
                compare_peers(output, row, rust, official, images=images)
                if images is not None:
                    for direction, (_, node) in PEER_DIRECTIONS.items():
                        qualify_images(images.output, row["nodes"][node], report["participants"], direction)
        elif case in DHT_SQLITE_CASES:
            direction, mode = DHT_SQLITE_CASES[case]
            clients, services, port = actors[direction]
            with comparison_case(report["cases"], case, direction=direction, cache=mode) as row:
                compare_sqlite(output, row, clients, services, port=port, mode=CacheMode(mode),
                               rust_service=services is rust, images=images)
                if images is not None:
                    qualify_images(images.output, row, report["participants"], direction)
        else:
            clients, services, port = actors[case]
            with comparison_case(report["cases"], case) as row:
                with running_node(output, row, clients, services, port=port) as node:
                    local_operations(node)
    inputs.verify()
    verify_digests(build_digests)


def add_options(parser):
    parser.add_argument("--capture-linux-images", action="store_true",
                        help="Retain direct peer and SQLite daemon images through graceful retirement")
    for role in ROLES:
        parser.add_argument(f"--rust-{role}-build-log", type=Path)


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, "dht", run,
                                     actors=tuple("rust-" + role for role in ROLES), select_cases=True,
                                     add_options=add_options))
