#!/usr/bin/env python3
"""Compare local DHT cache traffic using the same official C API client."""
import argparse
import base64
from enum import Enum
import os
from pathlib import Path
import platform
import secrets
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from build_dht_cache_traffic import PROBE as DHT_DRIVER
from daemon_compare.dht_contract import C_IPV4_PORT, RUST_TARGETS, CacheMode, configuration, put_arguments
from daemon_compare.network import require_private_network
from daemon_compare.processes import Harness, private_environment
from dht.node import TO_GNUNET, Node, Programs, new_key, read_hello
from dht.operations import Block
from dht.sqlite import observe_mode
from execution import recording
from group_resources import GroupSampler
from ipc_workload import MAX_OPERATIONS, MAX_TIMEOUT, STARTUP_RETRY_SECONDS
from native_probe import Transcript, result
from reporting import LOAD_METRICS, comparison, group_comparison, lifecycle_comparison, order


PAYLOAD_BYTES = 32
MAX_WINDOW = 16  # Stay within the Rust external cache's admission window.
# Two windows share the daemon. Keep their combined records within the common
# 1,024-entry retry budget for offline, unrouted PUTs.
MAX_PUT_GET_RECORDS = 512
DEFAULT_WARMUP = 128
# Keep the timed block below the 4 MiB quota and make SQLite's temporary
# store spill past the Rust service's 512 KiB page cache on both participants.
PRESSURE_BLOCKS = 32
PRESSURE_BYTES = 24 * 1024
STORAGE_POLICY = {
    CacheMode.MEMORY: {"c": "SQLite :memory:", "rust": "SQLite :memory:", "volatile": True},
    CacheMode.TEMPORARY: {
        "c": "named SQLite temporary file, journal=OFF",
        "rust": "SQLite-managed temporary database, rollback enabled, 512 KiB page cache",
        "volatile": True,
    },
}


class Workload(Enum):
    GET = "get"
    PUT_GET = "put-get"


def cache_pressure(mode):
    if mode is CacheMode.HEAP:
        return ()
    data = "a" * PRESSURE_BYTES
    return tuple(Block(new_key(), data) for _ in range(PRESSURE_BLOCKS))


def measure(harness, sampler, inputs, conf, key, payload, options, window):
    deadline = time.monotonic() + options.timeout
    read_fd, write_fd = os.pipe()
    label = f"dht-cache-window-{window}" if options.workload is Workload.GET else f"dht-put-get-window-{window}"
    try:
        try:
            argv = [inputs.programs["driver"], conf, key.hex(), payload.hex(), str(options.operations),
                    str(options.warmup), str(window), str(options.timeout), str(read_fd), options.workload.value]
            owner = harness.start(label, argv, env=harness.env | inputs.reference.environment,
                                  one_shot=True, pass_fds=(read_fd,))
        finally:
            os.close(read_fd)
        probe = Transcript(owner)
        probe.exact(b"WARM\n", deadline)
        sampler.begin(label)
        if os.write(write_fd, b"GO\n") != 3:
            raise OSError("incomplete DHT probe gate write")
        load = result(probe.read(deadline, size=256), operations=options.operations, window=window,
                      payload_bytes=len(payload))
        load["resources"] = sampler.end(endpoint_pss=True)
        probe.finish(harness, deadline)
        return load
    finally:
        os.close(write_fd)


def seed_cache(harness, inputs, conf, key, payload, args, cache_directory, owner, pressure):
    node = Node(harness, Programs({role: inputs.programs[f"c_{role}"]
                                   for role in ("put", "client")}, inputs.reference.environment), conf)
    raw_key = base64.b32encode(key).rstrip(b"=").translate(TO_GNUNET).decode("ascii")
    target = Block(raw_key, payload.decode("ascii"))
    for block in pressure:
        block.put(node)
    if pressure:
        pressure[-1].observe(node, "cache-pressure-hit", present=True)
    harness.command_logs("seed-test-block", [*node.argv("put"), *put_arguments(target.key, target.data)],
                         timeout=args.timeout)
    if args.cache is CacheMode.HEAP:
        return None
    target.observe(node, "cache-seed-hit", present=True)
    return observe_mode(node, owner["process"], cache_directory, args.cache)


def trial_backend(output, row, inputs, side, args, key, payload, pressure):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-perf-dht-", dir="/tmp") as directory:
        runtime = Path(directory).resolve(strict=True)
        cache_directory = runtime / "tmp"
        cache_directory.mkdir(mode=0o700)
        private = private_environment(runtime, empty_path=True) | {
            "TMPDIR": str(cache_directory), "SQLITE_TMPDIR": str(cache_directory),
        }
        official = private | inputs.reference.environment
        with Harness(output, official, report=row) as harness:
            conf = output / "dht.conf"
            conf.write_text(configuration(runtime, C_IPV4_PORT, args.cache, cache_records=args.cache_records),
                            encoding="utf-8")
            row["configuration"] = harness.record_configuration(conf)
            base = ["-c", conf, "-L", "ERROR"]
            services = [("pils", f"{side}_pils"), ("dht", f"{side}_service")]
            if side == "c":
                services.insert(0, ("statistics", "c_statistics"))
            owners = {}
            started = time.monotonic_ns()
            for name, role in services:
                owner = harness.start(name, [inputs.programs[role], *base], env=official if side == "c" else private)
                harness.ready_owned_unix(owner, runtime / f"{name}.sock", capture=False, interval=STARTUP_RETRY_SECONDS)
                owners[name] = owner
            row["startup_to_listeners_ns"] = time.monotonic_ns() - started
            # A listening socket can precede activation of the local DHT API.
            read_hello(harness, [inputs.programs["c_hello"], *base], env=official, label="dht-ready")
            row["startup_to_ready_ns"] = time.monotonic_ns() - started

            database = None
            with GroupSampler({name: owner["process"] for name, owner in owners.items()}, args.sample_interval) as sampler:
                row["readiness_resources"] = sampler.readiness()
                row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
                if args.workload is Workload.GET:
                    database = seed_cache(harness, inputs, conf, key, payload, args, cache_directory,
                                          owners["dht"], pressure)
                    if database is not None:
                        row["cache_backing"] = database.evidence()
                row["load"] = {str(window): measure(harness, sampler, inputs, conf, key, payload, args, window)
                               for window in (1, args.window)}
                row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)

            started = time.monotonic_ns()
            for owner in reversed(owners.values()):
                harness.finish(owner, require_stop=True)
            row["graceful_stop_ns"] = time.monotonic_ns() - started
            for name in owners:
                harness.check(name + "-socket-removed", not os.path.lexists(runtime / f"{name}.sock"))
            if database is not None:
                harness.check("cache-backing-retired", not os.path.lexists(database.path))
            harness.check("configuration-unchanged", harness.configurations_unchanged())


def compare(trials, windows, workload):
    loads = {}
    metrics = LOAD_METRICS if workload is Workload.GET else (*LOAD_METRICS, "verified_payload_bytes_per_second")
    for window in map(str, windows):
        def load(row, window=window):
            return row["load"][window]

        loads[window] = {metric: comparison(trials, lambda row: load(row)[metric]) for metric in metrics}
        loads[window]["resources"] = group_comparison(trials, lambda row: load(row)["resources"],
                                                      completed=lambda row: load(row)["operations"])
    return {"startup_to_listeners_ns": comparison(trials, lambda row: row["startup_to_listeners_ns"]),
            "startup_to_ready_ns": comparison(trials, lambda row: row["startup_to_ready_ns"]),
            **lifecycle_comparison(trials), "load": loads}


def run(args):
    output = args.output.absolute()
    trials = []
    mode = args.cache.value if args.cache is CacheMode.HEAP else "sqlite-" + args.cache.value
    profile = f"dht-local-{mode}-cache" if args.workload is Workload.GET else "dht-local-heap-put-get"
    report = {"schema": 1, "profile": profile, "platform": platform.platform(),
              "logical_cpus": os.cpu_count(), "trials": trials, "settings": {name: getattr(args, name) for name in (
                  "trials", "operations", "window", "warmup", "timeout", "idle_seconds", "sample_interval")}}
    sqlite = args.cache is not CacheMode.HEAP
    if sqlite:
        report["storage_policy"] = STORAGE_POLICY[args.cache]
    report["settings"].update(cache=mode, workload=args.workload.value, payload_bytes=PAYLOAD_BYTES,
                              startup_retry_seconds=STARTUP_RETRY_SECONDS,
                              pressure_blocks=PRESSURE_BLOCKS if sqlite else 0,
                              pressure_payload_bytes=PRESSURE_BYTES if sqlite else 0)
    if args.workload is Workload.PUT_GET:
        report["settings"].update(working_set_records=args.cache_records,
                                  load_rate_metric="verified_payload_bytes_per_second")
    with recording(output, report) as bind:
        report["network"] = require_private_network()
        receipts = {"rust_service": args.rust_service_build, "rust_pils": args.rust_pils_build}
        inputs = bind(args.reference, "dht", targets={role: RUST_TARGETS[role] for role in receipts}, receipts=receipts,
                      build_probe=DHT_DRIVER, driver_build=args.c_driver_build)
        for trial in range(args.trials):
            key, payload = secrets.token_bytes(64), secrets.token_hex(PAYLOAD_BYTES // 2).encode("ascii")
            pressure = cache_pressure(args.cache)
            pair = {"order": order(trial), "backends": {}}
            trials.append(pair)
            for side in pair["order"]:
                name = f"trial-{trial + 1}-{side}"
                row = pair["backends"][side] = {"path": name}
                trial_backend(output / name, row, inputs, side, args, key, payload, pressure)
        report["comparison"] = compare(trials, (1, args.window), args.workload)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="official --with-dht build receipt")
    parser.add_argument("--c-driver-build", type=Path, help="reuse a DHT cache driver build receipt")
    parser.add_argument("--rust-service-build", type=Path, required=True, help="DHT build_actor.py receipt")
    parser.add_argument("--rust-pils-build", type=Path, required=True, help="PILS build_actor.py receipt")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--cache", choices=tuple(mode.value for mode in CacheMode), default=CacheMode.HEAP.value,
                        help="heap or SQLite (memory or temporary file)")
    parser.add_argument("--workload", choices=tuple(mode.value for mode in Workload), default=Workload.GET.value,
                        help="GET a preloaded block (default) or PUT and read back fresh heap cache blocks")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--operations", type=int,
                        help="verified operations per timed window (default: 5000 GETs or 384 PUT/GETs)")
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="verified operations before each timed window")
    parser.add_argument("--window", type=int, default=MAX_WINDOW,
                        help="maximum outstanding operations in the second load case")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per probe")
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05)
    args = parser.parse_args(argv)
    args.cache = CacheMode(args.cache)
    args.workload = Workload(args.workload)
    writing = args.workload is Workload.PUT_GET
    if writing and args.cache is not CacheMode.HEAP:
        parser.error("--workload put-get requires --cache heap")
    if args.operations is None:
        args.operations = MAX_PUT_GET_RECORDS - DEFAULT_WARMUP if writing else 5000
    for name, minimum, maximum in (
            ("trials", 1, 8), ("window", 2, MAX_WINDOW), ("operations", args.window, MAX_OPERATIONS),
            ("warmup", 1, MAX_OPERATIONS), ("timeout", 1, MAX_TIMEOUT), ("idle_seconds", .1, 30),
            ("sample_interval", .02, 1)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name.replace('_', '-')} must be between {minimum:g} and {maximum:g}")
    records = args.operations + args.warmup
    if writing and records > MAX_PUT_GET_RECORDS:
        parser.error(f"--operations plus --warmup must not exceed {MAX_PUT_GET_RECORDS} for PUT/GET")
    args.cache_records = 2 * records if writing else None
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
