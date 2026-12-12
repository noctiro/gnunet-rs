#!/usr/bin/env python3
"""Compare full FS insertion into a fresh local SQLite DATASTORE."""

import argparse
from collections import Counter
from hashlib import sha512
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from fs_content import (
    ANONYMITY, CHK, DATA_BLOCK_BYTES, FIXTURE_ID, FULL_INSERT_FLAGS, MAX_BYTES, PRIORITY,
    PROFILE as FS_PROFILE, PUBLISH, REPLICATION, Source, publication_uri,
)
from command_resources import measure_command
from daemon_compare import datastore_contract
from daemon_compare.base32 import encode as encode_base32
from daemon_compare.datastore_contract import _RECORD as BACKUP_RECORD
from daemon_compare.processes import Harness, private_environment
from daemon_compare.sqlite_witness import database_witness
from datastore_ipc import verify_empty
from execution import recording
from group_resources import GroupSampler
from ipc_workload import MAX_TIMEOUT, STARTUP_RETRY_SECONDS, connect
from profiles import PROFILES
from reporting import comparison, lifecycle_comparison, order, transfer_comparison
import sqlite_footprint


PROFILE_ID = "fs-publish"
# FS content storage as defined in the upstream fs.h, fs_api.h and
# gnunet_dht_block_types.h. This profile stays within one level of IBLOCKs.
DATA, INODE = 1, 2
MAC_BYTES = 16
CHK_PAIR_BYTES = 2 * sha512().digest_size
RUST_TARGETS = {
    "rust_publish": ("bin", PUBLISH, "apps/gnunet-cli/Cargo.toml"),
    "rust_service": datastore_contract.RUST_TARGETS["rust_service"],
}


def layout(size):
    """Expected block types and encrypted lengths for the distinct fixture leaves."""
    if not 1 <= size <= MAX_BYTES:
        raise ValueError("FS fixture exceeds the supported CHK tree size")
    complete, tail = divmod(size, DATA_BLOCK_BYTES)
    leaves = complete + bool(tail)
    result = Counter()
    if complete:
        result[(DATA, DATA_BLOCK_BYTES + MAC_BYTES)] = complete
    if tail:
        result[(DATA, tail + MAC_BYTES)] = 1
    if leaves > 1:
        result[(INODE, leaves * CHK_PAIR_BYTES + MAC_BYTES)] = 1
    return result


def backup_blocks(stream, uri, size, not_expired_before):
    """Verify the complete bounded dump and return the normalized content hashes."""
    expected = layout(size)
    chk = CHK.fullmatch(uri.encode("ascii"))
    if chk is None or chk[3] != str(size).encode("ascii"):
        raise ValueError("expected a canonical CHK matching the fixture")
    root_kind = DATA if size <= DATA_BLOCK_BYTES else INODE
    if stream.read(len(datastore_contract.BACKUP_MAGIC)) != datastore_contract.BACKUP_MAGIC:
        raise ValueError("invalid DATASTORE backup header")
    records = {}
    root = False
    for _ in range(sum(expected.values())):
        header = stream.read(BACKUP_RECORD.size)
        if len(header) != BACKUP_RECORD.size:
            raise ValueError("missing FS content records in DATASTORE backup")
        length, kind, priority, anonymity, replication, expiration, key = BACKUP_RECORD.unpack(header)
        if not expected[(kind, length)] or key in records:
            raise ValueError("unexpected FS block type, size or duplicate hash")
        expected[(kind, length)] -= 1
        if (priority, anonymity, replication) != (PRIORITY, ANONYMITY, REPLICATION) or expiration <= not_expired_before:
            raise ValueError("FS content record did not retain the requested publication metadata")
        block = stream.read(length)
        if len(block) != length or sha512(block).digest() != key:
            raise ValueError("FS content record does not match its ciphertext hash")
        if kind == root_kind:
            root |= encode_base32(key) == chk[2]
        records[key] = {"type": kind, "bytes": length, "sha512": key.hex()}
    if stream.read(1):
        raise ValueError("unexpected extra DATASTORE backup records")
    if not root:
        raise ValueError("DATASTORE backup is missing the published CHK root")
    return [records[key] for key in sorted(records)]


def backend(output, runtime, row, actors, source, side, args):
    output.mkdir(mode=0o700)
    private = private_environment(runtime, empty_path=True)
    for key in ("TMPDIR", "TMP", "TEMP"):
        private[key] = str(runtime)
    official = private | actors.reference.environment
    environment = official if side == "c" else private
    fixture = PROFILES["datastore"].configure(runtime)
    services = [(dep.reference_role, f"c_{dep.reference_role}", dep.endpoint, official)
                for dep in fixture.dependencies_for(side)]
    services.append(("datastore", f"{side}_service", fixture.endpoint, environment))
    if any(len(os.fsencode(endpoint)) > 95 for _, _, endpoint, _ in services):
        raise ValueError("the private Unix socket path is too long; set TMPDIR to a short directory")
    programs = actors.programs
    options = ("-c", fixture.path, "-L", "ERROR")
    with Harness(output, private, report=row) as harness:
        row["configuration"] = harness.record_configuration(fixture.path, copy_to=output / fixture.path.name)

        def start(suffix):
            owners = {}
            for name, role, endpoint, env in services:
                owner = harness.start(name + suffix, [programs[role], *options], env=env, cwd=runtime)
                harness.ready(owner, endpoint, verify_owner=platform.system() == "Linux", capture=False,
                              interval=STARTUP_RETRY_SECONDS)
                owners[name] = owner
            return owners

        def stop(owners):
            for name, _, endpoint, _ in reversed(services):
                owner = owners[name]
                harness.finish(owner, require_stop=True)
                harness.check(owner["row"]["name"] + "-socket-removed", not os.path.lexists(endpoint))

        harness.check("fresh-database", not os.path.lexists(fixture.database))
        started = time.monotonic_ns()
        owners = start("")
        deadline = time.monotonic() + args.timeout
        with connect(fixture.endpoint, deadline) as peer:
            verify_empty(peer, deadline)
        row["startup_to_checked_operation_ns"] = time.monotonic_ns() - started

        # Read the same source before each measurement, with no previous rows
        # for its key. Repeating the command on the same database measures deduplication.
        source.verify()
        minimum_expiration = time.time_ns() // 1000
        processes = {name: owner["process"] for name, owner in owners.items()}
        with GroupSampler(processes, args.sample_interval) as sampler:
            row["readiness_resources"] = sampler.readiness()
            row["idle_resources"] = sampler.quiet("idle", args.idle_seconds)
            logs, row["publication"] = measure_command(
                harness, sampler, "publish", [programs[f"{side}_publish"], *options, *FULL_INSERT_FLAGS, source.path],
                env=environment, timeout=args.timeout)
            with logs.stdout.open("rb") as stream:
                row["chk_uri"] = publication_uri(stream, source.path, source.size, source.single_block_key)
            row["postload_idle_resources"] = sampler.quiet("postload-idle", args.idle_seconds)
        started = time.monotonic_ns()
        stop(owners)
        row["graceful_stop_ns"] = time.monotonic_ns() - started
        row["sqlite_footprint"] = {"final_stop": sqlite_footprint.snapshot(fixture.database)}

        # Use the same official reader outside the clock in both deployments.
        # A successful CLI exit alone does not prove insertion or persistence.
        backup = runtime / "stored.backup"
        with database_witness(fixture.database) as original:
            harness.check("configured-sqlite-database", original["header"] == datastore_contract.SQLITE_MAGIC.hex())
            restarted = start("-restarted")
            harness.command_logs("dump", [programs["c_client"], *options, "--dump", "--file", backup],
                                 env=official, timeout=args.timeout)
            with backup.open("rb") as stream:
                row["stored_blocks"] = backup_blocks(stream, row["chk_uri"], source.size, minimum_expiration)
            with database_witness(fixture.database) as reopened:
                harness.check("reopened-original-database", reopened == original)
            stop(restarted)
        harness.check("configuration-unchanged", harness.configurations_unchanged())
        row["publication"]["verified_payload_bytes_per_second"] = source.size * 1e9 / row["publication"]["elapsed_ns"]


def compare(trials):
    return {
        "startup_to_checked_operation_ns": comparison(trials, lambda row: row["startup_to_checked_operation_ns"]),
        **lifecycle_comparison(trials),
        "publication": transfer_comparison(trials, "publication"),
        "sqlite_footprint": {"final_stop": {
            metric: comparison(trials, lambda row: row["sqlite_footprint"]["final_stop"][metric])
            for metric in sqlite_footprint.METRICS
        }},
    }


def run(args):
    output = args.output.absolute()
    trials = []
    report = {
        "schema": 2, "profile_id": PROFILE_ID, "profile": f"{PROFILE_ID} ({args.bytes:,} bytes)",
        "platform": platform.platform(),
        "logical_cpus": os.cpu_count(), "trials": trials, "storage_policy": PROFILES["datastore"].storage_policy,
        "settings": {field: getattr(args, field) for field in
                     ("bytes", "trials", "timeout", "idle_seconds", "sample_interval")},
    }
    with recording(output, report) as bind:
        inputs = bind(args.reference, datastore_contract.PROFILE, targets=RUST_TARGETS,
                      receipts={"rust_publish": args.rust_publish_build, "rust_service": args.rust_datastore_build},
                      additional_reference_profiles=(FS_PROFILE,))
        with tempfile.TemporaryDirectory(prefix="gn-fs-publish-") as scratch:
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
                    actual = row["chk_uri"], row["stored_blocks"]
                    if witness is None:
                        witness = actual
                    elif actual != witness:
                        raise ValueError("C and Rust did not publish identical CHK and stored content blocks")
            source.verify()
        report["comparison"] = compare(trials)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="C --with-datastore --with-fs-scan-benchmark receipt")
    parser.add_argument("--rust-publish-build", type=Path, required=True)
    parser.add_argument("--rust-datastore-build", type=Path, required=True)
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
