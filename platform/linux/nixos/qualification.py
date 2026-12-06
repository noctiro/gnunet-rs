#!/usr/bin/env python3
"""Record and replay NixOS VM qualification on both native architectures."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import stat
import subprocess


ROOT = Path(__file__).resolve().parents[3]
PINS = Path(__file__).with_name("ci-inputs.json")
REQUIRED = {"x86_64-linux": "x86_64", "aarch64-linux": "aarch64"}
ARTIFACT = "nixos-vm-"
LOG = "vm.log"
RECEIPT = "qualification.json"
WITNESS = b"GNUNET_NIXOS_VM "
LOG_BYTES = 128 << 20
RECEIPT_BYTES = 64 << 10
SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
NIX_BASE32 = "0-9abcdfghijklmnpqrsvwxyz"
STORE_PATH = re.compile(rf"/nix/store/[{NIX_BASE32}]{{32}}-[A-Za-z0-9+._?=-]+")
NAR_HASH = re.compile(rf"sha256:[{NIX_BASE32}]{{52}}")


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def clean_checkout():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", ROOT, *args], text=True)

    revision = git("rev-parse", "--verify", "HEAD^{commit}").strip()
    if not REVISION.fullmatch(revision) or git("status", "--porcelain=v1", "--untracked-files=normal",
                                             "--ignore-submodules=none"):
        raise ValueError("NixOS qualification requires a clean candidate checkout")
    return revision


def pins():
    data = json.loads(PINS.read_bytes())
    if (not isinstance(data, dict) or data.keys() != {"nixpkgs", "rust-overlay"}
            or any(not isinstance(revision, str) or not REVISION.fullmatch(revision) for revision in data.values())):
        raise ValueError("NixOS qualification needs pinned Nixpkgs and rust-overlay Git revisions")
    return {key: data[key] for key in ("nixpkgs", "rust-overlay")}


def regular(path, size_limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= size_limit:
        raise ValueError(f"Expected a regular, nonempty NixOS artifact of at most {size_limit} bytes: {path}")
    return path


def store_path(value):
    return isinstance(value, str) and STORE_PATH.fullmatch(value) is not None


def observations(raw, system):
    got = json.loads(raw)
    if (not isinstance(got, dict) or got.keys() != {"machine", "package", "lifecycle", "processes", "arm"}
            or got["machine"] != REQUIRED[system] or not store_path(got["package"])):
        raise ValueError(f"Expected a complete guest observation on {system}")
    lifecycle = got["lifecycle"]
    first = lifecycle[0] if isinstance(lifecycle, list) and lifecycle else None
    ready = re.fullmatch(r"READY ([0-9a-f]{64}) tcp=none udp=none", first) if isinstance(first, str) else None
    if not ready or ready[1] == "0" * 64 or lifecycle != [first, "STOPPED", first, "STOPPED"]:
        raise ValueError("NixOS node must retire twice with the original peer identity")
    pids = got["processes"]
    if (not isinstance(pids, list) or len(pids) != 2 or any(type(pid) is not int or pid <= 1 for pid in pids)
            or pids[0] == pids[1]):
        raise ValueError("Expected two distinct retired NixOS service processes")
    statistics = "statistics (binary='gnunet-service-statistics', status={})"
    arm = {"before_trigger": statistics.format("stopped"), "after_trigger": statistics.format("started"), "value": "42"}
    if got["arm"] != [arm, arm]:
        raise ValueError("NixOS per-user ARM did not activate STATISTICS and retain its value across restart")
    return got


def read_log(path, system, revision, inputs):
    digest = hashlib.sha256()
    size = 0
    witness, vm_result = None, None
    with regular(path, LOG_BYTES).open("rb") as stream:
        for key, value in (("source", revision), *inputs.items()):
            line = f"{key}={value}\n".encode("ascii")
            if stream.read(len(line)) != line:
                raise ValueError(f"NixOS VM log did not use the candidate {key}")
            digest.update(line)
            size += len(line)
        at_line_start = True
        while raw := stream.readline(min(LOG_BYTES - size + 1, 64 << 10)):
            size += len(raw)
            if size > LOG_BYTES:
                raise ValueError("NixOS VM log exceeds its size limit")
            digest.update(raw)
            line = raw.rstrip(b"\r\n")
            complete = at_line_start and raw.endswith(b"\n")
            at_line_start = raw.endswith(b"\n")
            if complete and line.startswith(WITNESS):
                if witness is not None:
                    raise ValueError("NixOS VM log has multiple guest completion observations")
                witness = observations(line[len(WITNESS):], system)
            elif complete and witness is not None and store_path(line.decode("utf-8", errors="replace")):
                if vm_result is not None:
                    raise ValueError("NixOS VM log has multiple result paths")
                vm_result = line.decode("ascii")
    if witness is None or vm_result is None or witness["package"] == vm_result:
        raise ValueError("NixOS VM log lacks a successful guest observation and a distinct Nix build result")
    return {"bytes": size, "sha256": digest.hexdigest()}, witness, vm_result


def local_nar_hash(path):
    result = subprocess.check_output(["nix-store", "--query", "--hash", path], text=True).strip()
    if not NAR_HASH.fullmatch(result):
        raise ValueError(f"Expected a Nix SHA-256 NAR hash for {path}")
    return result


def qualification(directory, system, revision, nar_hash):
    inputs = pins()
    log, runtime, vm_result = read_log(directory / LOG, system, revision, inputs)
    return {
        "schema": 1, "kind": "nixos-native-vm", "revision": revision, "system": system, "inputs": inputs,
        "vm": {"path": vm_result, "nar_hash": nar_hash(vm_result)},
        "package": {"path": runtime["package"], "nar_hash": nar_hash(runtime["package"])},
        "runtime": runtime, "log": log,
    }


def record(directory, system):
    revision = clean_checkout()
    if platform.system() != "Linux" or platform.machine() != REQUIRED[system]:
        raise ValueError(f"NixOS VM result must be recorded on native {system}")
    receipt = qualification(directory, system, revision, local_nar_hash)
    raw = canonical(receipt)
    with (directory / RECEIPT).open("xb") as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def replay(root, revision, expected):
    if clean_checkout() != revision:
        raise ValueError(f"NixOS replay requires the clean checkout of candidate {revision}")
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(f"Expected the downloaded NixOS VM artifacts: {root}")
    result = {}
    for system in REQUIRED:
        directory = root / f"{ARTIFACT}{system}"
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError(f"Expected the retained NixOS VM evidence directory: {directory}")
        with regular(directory / RECEIPT, RECEIPT_BYTES).open("rb") as stream:
            raw = stream.read(RECEIPT_BYTES + 1)
        if hashlib.sha256(raw).hexdigest() != expected[system]:
            raise ValueError(f"{system}: NixOS receipt does not match the original CI summary SHA-256")
        frozen = json.loads(raw)

        def nar_hash(path):
            for role in ("vm", "package"):
                row = frozen[role]
                digest = row["nar_hash"]
                if row["path"] == path and isinstance(digest, str) and NAR_HASH.fullmatch(digest):
                    return digest
            raise ValueError(f"{system}: no original Nix store identity for {path}")

        report = qualification(directory, system, revision, nar_hash)
        if canonical(report) != raw:
            raise ValueError(f"{system}: NixOS receipt does not match the candidate or retained VM evidence")
        result[system] = report
    return result


def summary_digests(entries):
    digests = {}
    for entry in entries:
        system, _, digest = entry.partition("=")
        if system not in REQUIRED or system in digests or not SHA256.fullmatch(digest):
            raise ValueError(f"Expected one original CI summary SHA-256 for {system!r}")
        digests[system] = digest
    if missing := REQUIRED.keys() - digests.keys():
        raise ValueError(f"Missing NixOS CI summary SHA-256 for {', '.join(sorted(missing))}")
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    writer = commands.add_parser("record", help="bind a successful native VM run to a receipt")
    writer.add_argument("directory", type=Path)
    writer.add_argument("--system", required=True, choices=REQUIRED)
    reader = commands.add_parser("replay", help="recheck the downloaded VM evidence without Nix")
    reader.add_argument("directory", type=Path)
    reader.add_argument("--revision", required=True)
    reader.add_argument("--receipt-sha256", required=True, action="append", metavar="SYSTEM=SHA256")
    args = parser.parse_args()
    try:
        if args.command == "record":
            print(record(args.directory, args.system))
        else:
            checked = replay(args.directory, args.revision, summary_digests(args.receipt_sha256))
            print(f"Verified retained NixOS VM evidence for {args.revision}: {', '.join(checked)}")
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
