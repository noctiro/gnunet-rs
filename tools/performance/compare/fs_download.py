#!/usr/bin/env python3
"""Compare local FS retrieval through C and Rust services with one download client."""

import argparse
import os
from pathlib import Path
import platform
import stat
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from build_reference import sha256
from daemon_compare import datastore_contract
from daemon_compare.identity import create_peer_key
from daemon_compare.processes import Harness, private_environment

from command_resources import measure_command
from datastore_ipc import verify_empty
from execution import recording
from fs_content import ANONYMITY, FIXTURE_ID, FULL_INSERT_FLAGS, MAX_BYTES, Source, publication_uri
from group_resources import GroupSampler
from ipc_workload import MAX_TIMEOUT, STARTUP_RETRY_SECONDS, connect
from profiles import PROFILES
from reporting import comparison, lifecycle_comparison, order, transfer_comparison


PROFILE = "fs_download_benchmark"
PROFILE_ID = "fs-download"
DOWNLOAD = "gnunet-download"
DATASTORE_QUEUE_SIZE = 32
REQUEST_PARALLELISM = DATASTORE_QUEUE_SIZE // 2
RUST_TARGETS = {
    "rust_download": ("bin", DOWNLOAD, "apps/gnunet-cli/Cargo.toml"),
    "rust_fs": ("bin", "gnunet-service-fs", "apps/gnunet-service-fs/Cargo.toml"),
    "rust_pils": ("bin", "gnunet-service-pils", "apps/gnunet-service-pils/Cargo.toml"),
    "rust_service": datastore_contract.RUST_TARGETS["rust_service"],
}


def services(fixture, side):
    runtime = fixture.path.parent
    return (
        *((dep.reference_role, f"c_{dep.reference_role}", dep.endpoint) for dep in fixture.dependencies_for(side)),
        ("datastore", f"{side}_service", fixture.endpoint),
        ("pils", f"{side}_pils", runtime / "pils.sock"),
        ("fs", f"{side}_fs", runtime / "fs.sock"),
    )


def configure(runtime):
    fixture = PROFILES["datastore"].configure(runtime)
    peer_key = runtime / "peer.key"
    create_peer_key(peer_key)
    with fixture.path.open("a", encoding="utf-8") as config:
        config.write(f"""
[PEER]
PRIVATE_KEY = {peer_key}

[fs-rust]
DIRECTORY = {runtime / 'index-rust'}
GAP = NO
DIRECT_CADET = NO
SERVE_CADET = NO

[fs]
INDEXDB = {runtime / 'index-c'}
DISABLE_ANON_TRANSFER = YES
DELAY = NO
CONTENT_CACHING = NO
CONTENT_PUSHING = NO
DATASTORE_QUEUE_SIZE = {DATASTORE_QUEUE_SIZE}
MAX_CADET_CLIENTS = 0
""")
        # C FS constructs clients for the unused peer routes even in a local
        # deployment. All of those endpoints are private, with no TCP fallback.
        for name in ("fs", "pils", "peerstore", "core", "dht", "cadet", "identity", "arm"):
            if name != "fs":
                config.write(f"\n[{name}]\n")
            config.write(f"""UNIXPATH = {runtime / (name + '.sock')}
PORT = 0
HOSTNAME = localhost
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
""")
    return fixture


def verify_download(path, source):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != source.size or sha256(path) != source.digest:
        raise ValueError("download did not produce the original file")


def download_arguments(program, options, uri, path):
    if os.path.lexists(path):
        raise ValueError("download destination already exists")
    return [program, *options, "--no-network", "--delete-incomplete", "--anonymity", str(ANONYMITY),
            "--request-parallelism", str(REQUEST_PARALLELISM), "--output", path, uri]


def backend(output, runtime, row, inputs, source, side, args):
    output.mkdir(mode=0o700)
    private = private_environment(runtime, empty_path=True) | {key: str(runtime) for key in ("TMPDIR", "TMP", "TEMP")}
    official = private | inputs.reference.environment
    fixture = configure(runtime)
    programs = inputs.programs
    options = ("-c", fixture.path, "-L", "ERROR")
    owners = {}
    with Harness(output, private, report=row) as harness:
        row["configuration"] = harness.record_configuration(fixture.path, copy_to=output / "fs-download.conf")
        harness.check("fresh-database", not os.path.lexists(fixture.database))
        started = time.monotonic_ns()
        for name, role, endpoint in services(fixture, side):
            if len(os.fsencode(endpoint)) > 95:
                raise ValueError("the private Unix socket path is too long; set TMPDIR to a short directory")
            owner = harness.start(name, [programs[role], *options], cwd=runtime,
                                  env=official if role.startswith("c_") else private)
            harness.ready(owner, endpoint, verify_owner=platform.system() == "Linux", capture=False,
                          interval=STARTUP_RETRY_SECONDS)
            owners[name] = owner, endpoint
        deadline = time.monotonic() + args.timeout
        with connect(fixture.endpoint, deadline) as peer:
            verify_empty(peer, deadline)

        # Seed both stores with the same official publisher. It is outside
        # the measured download and uses nonindexed DATASTORE insertion.
        seed = harness.command_logs("seed", [programs["c_publish"], *options, *FULL_INSERT_FLAGS, source.path],
                                    env=official, timeout=args.timeout)
        with seed.stdout.open("rb") as stream:
            row["chk_uri"] = uri = publication_uri(stream, source.path, source.size, source.single_block_key)
        driver = programs["rust_download"]
        warmup = runtime / "warmup.bin"
        harness.command_logs("warmup", download_arguments(driver, options, uri, warmup),
                             env=private, timeout=args.timeout)
        verify_download(warmup, source)
        row["startup_to_checked_operation_ns"] = time.monotonic_ns() - started
        warmup.unlink()

        processes = {name: owner["process"] for name, (owner, _) in owners.items()}
        with GroupSampler(processes, args.sample_interval) as sampler:
            row["readiness_resources"] = sampler.readiness()
            row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
            destination = runtime / "download.bin"
            _, load = measure_command(harness, sampler, "download", download_arguments(driver, options, uri, destination),
                                      env=private, timeout=args.timeout)
            verify_download(destination, source)
            row["download"] = load | {"sha256": source.digest,
                                      "verified_payload_bytes_per_second": source.size * 1e9 / load["elapsed_ns"]}
            row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)
        stopped = time.monotonic_ns()
        for name, (owner, endpoint) in reversed(owners.items()):
            harness.finish(owner, require_stop=True)
            harness.check(f"{name}-socket-removed", not os.path.lexists(endpoint))
        row["graceful_stop_ns"] = time.monotonic_ns() - stopped
        harness.check("configuration-unchanged", harness.configurations_unchanged())


def compare(trials):
    return {
        "startup_to_checked_operation_ns": comparison(trials, lambda row: row["startup_to_checked_operation_ns"]),
        **lifecycle_comparison(trials),
        "download": transfer_comparison(trials, "download"),
    }


def run(args):
    output = args.output.absolute()
    trials = []
    report = {
        "schema": 1, "profile_id": PROFILE_ID, "profile": f"{PROFILE_ID}-local ({args.bytes:,} bytes)",
        "platform": platform.platform(), "logical_cpus": os.cpu_count(), "trials": trials,
        "storage_policy": PROFILES["datastore"].storage_policy,
        "settings": {field: getattr(args, field) for field in
                     ("bytes", "trials", "timeout", "idle_seconds", "sample_interval")} |
                    {"driver": "rust_download", "seed_client": "c_publish",
                     "request_parallelism": REQUEST_PARALLELISM, "anonymity": ANONYMITY,
                     "local_only": True, "cache": "warm"},
    }
    with recording(output, report) as bind:
        receipts = {"rust_download": args.rust_download_build, "rust_fs": args.rust_fs_build,
                    "rust_pils": args.rust_pils_build, "rust_service": args.rust_datastore_build}
        inputs = bind(args.reference, PROFILE, targets=RUST_TARGETS, receipts=receipts,
                      additional_reference_profiles=(datastore_contract.PROFILE,))
        with tempfile.TemporaryDirectory(prefix="gn-fs-get-") as scratch:
            runtime = Path(scratch).resolve()
            source = Source.create(runtime / "content.bin", args.bytes)
            report["fixture"] = {"generator": FIXTURE_ID, "bytes": source.size, "sha256": source.digest}
            witness = None
            for trial in range(args.trials):
                pair = {"order": order(trial), "backends": {}}
                trials.append(pair)
                for side in pair["order"]:
                    name = f"trial-{trial + 1}-{side}"
                    row = pair["backends"][side] = {"path": name}
                    with tempfile.TemporaryDirectory(prefix="run-", dir=runtime) as deployment:
                        backend(output / name, Path(deployment), row, inputs, source, side, args)
                    if witness is None:
                        witness = row["chk_uri"]
                    elif row["chk_uri"] != witness:
                        raise ValueError("the seed publisher returned different CHKs for the same file")
            source.verify()
        report["deployment"] = {
            side: {"process_roles": list(row["readiness_resources"]["actors"])}
            for side, row in trials[0]["backends"].items()
        }
        report["comparison"] = compare(trials)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="C --with-datastore --with-fs-download-benchmark receipt")
    for actor in ("download", "fs", "pils", "datastore"):
        parser.add_argument(f"--rust-{actor}-build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--bytes", type=int, default=(4 << 20) + 1)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--sample-interval", type=float, default=.05)
    args = parser.parse_args(argv)
    for name, minimum, maximum in (
            ("bytes", 1, MAX_BYTES), ("trials", 1, 12), ("timeout", 1, MAX_TIMEOUT),
            ("idle_seconds", .1, 30), ("sample_interval", .02, 1)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name.replace('_', '-')} must be between {minimum:g} and {maximum:g}")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
