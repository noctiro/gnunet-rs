#!/usr/bin/env python3
"""Build one benchmark actor and bind its Cargo log to the executable bytes."""

import argparse
from hashlib import sha256 as hash_bytes
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [path for path in (str(TOOLS / "reference"), str(TOOLS)) if path not in sys.path]

from build_reference import sha256
from rust_build.artifacts import CargoArtifacts, MAX_CARGO_LOG
from source_fingerprint import file_mode


ROOT = TOOLS.parent
ACTOR_BUILD_KIND = "performance-rust-actor"
MAX_ACTOR_RECEIPT = 64 << 10
WORKSPACE_BUILD_INPUTS = ("Cargo.lock", "Cargo.toml", "rust-toolchain.toml", "rust-toolchain",
                          ".cargo/config.toml", ".cargo/config")
TARGET_NAME = re.compile(r"[-_a-zA-Z0-9]+")
UNMERGED = {b"DD", b"AU", b"UD", b"UA", b"DU", b"AA", b"UU"}
BUILD_OVERRIDES = {
    "CARGO_BUILD_JOBS", "CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR",
    "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "RUSTFLAGS", "RUSTUP_TOOLCHAIN",
    "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
}


def _dirty_fingerprint(git, status):
    # HEAD covers unchanged paths. Read the index metadata and hash only the
    # worktree paths Git reports, so ignored build outputs stay out of scope.
    index = git("ls-files", "--stage", "-z")
    fingerprint = hash_bytes()
    for field in (index, status):
        fingerprint.update(len(field).to_bytes(8, "big"))
        fingerprint.update(field)
    for entry in status.rstrip(b"\0").split(b"\0"):
        flags, name = entry[:2], os.fsdecode(entry[3:])
        if flags in UNMERGED:
            raise ValueError(f"benchmark input has unresolved merge stages: {name}")
        if flags[1:] == b"D" or flags == b"D ":
            # A removed tracked path can be an ancestor of a new path.
            # Do not follow it; Git reports the replacement separately.
            continue
        path = ROOT / name
        mode = file_mode(path)
        if not stat.S_ISREG(mode):
            raise ValueError(f"uncommitted benchmark input is not a regular file: {path}")
        fingerprint.update(b"F")
        fingerprint.update(mode.to_bytes(4, "big"))
        fingerprint.update(bytes.fromhex(sha256(path)))
    return fingerprint.hexdigest()


def workspace_source():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", str(ROOT), *args], timeout=30)

    revision = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    status = git("status", "--porcelain=v1", "--no-renames", "--untracked-files=all", "--ignore-submodules=none", "-z")
    files = {name: sha256(ROOT / name) for name in WORKSPACE_BUILD_INPUTS if (ROOT / name).is_file()}
    if "Cargo.lock" not in files:
        raise ValueError("Rust performance builds require the workspace lockfile")
    source = {"revision": revision, "dirty": bool(status), "files": files}
    if status:
        source["uncommitted_sha256"] = _dirty_fingerprint(git, status)
    return source


def bounded_read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Rust build input exceeds size limit: {path}")
    return raw


def cargo_log_path(receipt):
    return receipt.with_suffix(".cargo.jsonl")


def actor_target(root, kind, name, manifest):
    return {"kind": kind, "name": name, "manifest": manifest, "manifest_sha256": sha256(root / manifest)}


def tool_version(command):
    return subprocess.check_output([command, "-vV"], cwd=ROOT, text=True, timeout=15).strip()


def build(args, *, manifest=None):
    output = args.output.absolute()
    log = cargo_log_path(output)
    manifest = Path(manifest) if manifest is not None else Path("apps") / args.app / "Cargo.toml"
    if not (ROOT / manifest).is_file():
        raise ValueError(f"no benchmark app manifest: {manifest}")

    argv = ["cargo", "build", "--release", "--locked", "--manifest-path", manifest.as_posix(), "--bin", args.bin,
            "--message-format=json-render-diagnostics"]
    if args.jobs is not None:
        argv.extend(("--jobs", str(args.jobs)))
    if args.no_default_features:
        argv.append("--no-default-features")
    for features in args.features:
        argv.extend(("--features", features))

    output.parent.mkdir(parents=True, exist_ok=True)
    source = workspace_source()
    target = actor_target(ROOT, "bin", args.bin, manifest.as_posix())
    rustc = os.environ.get("RUSTC") or os.environ.get("CARGO_BUILD_RUSTC") or "rustc"
    toolchain = {"cargo": tool_version("cargo"), "rustc": tool_version(rustc)}
    overrides = {key: value for key, value in os.environ.items()
                 if key in BUILD_OVERRIDES or key.startswith("CARGO_PROFILE_RELEASE_")
                 or (key.startswith("CARGO_TARGET_") and key.endswith(("_RUSTFLAGS", "_LINKER")))}
    with TemporaryDirectory(prefix=".actor-", dir=output.parent) as scratch:
        stage = Path(scratch)
        staged_log = stage / log.name
        with staged_log.open("xb") as stream:
            subprocess.run(argv, cwd=ROOT, stdout=stream, check=True)
        raw_log = bounded_read(staged_log, MAX_CARGO_LOG)
        binary = CargoArtifacts(raw_log).isolated_executable("bin", args.bin, ROOT / manifest, optimized=True)
        binary = binary.resolve(strict=True)
        digest = sha256(binary)
        if source != workspace_source() or target != actor_target(ROOT, "bin", args.bin, manifest.as_posix()):
            raise ValueError("Rust source inputs changed while building the benchmark actor")
        receipt = {
            "schema": 1, "kind": ACTOR_BUILD_KIND,
            "host": {"system": platform.system(), "machine": platform.machine()}, "source": source,
            "target": target,
            "toolchain": toolchain, "argv": argv, "overrides": overrides,
            "artifact": {"path": str(binary), "sha256": digest},
            "cargo_log": {"path": log.name, "sha256": hash_bytes(raw_log).hexdigest()},
        }
        staged_receipt = stage / output.name
        staged_receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        staged_log.replace(log)
        staged_receipt.replace(output)
    return output


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", required=True, help="app directory under apps/")
    parser.add_argument("--bin", help="one binary target (defaults to the app name)")
    parser.add_argument("--jobs", type=int)
    parser.add_argument("--no-default-features", action="store_true")
    parser.add_argument("--features", action="append", default=[])
    parser.add_argument("--output", type=Path, required=True, help="build receipt (.json)")
    args = parser.parse_args(argv)
    if args.bin is None:
        args.bin = args.app
    if not all(TARGET_NAME.fullmatch(value) for value in (args.app, args.bin)):
        parser.error("--app and --bin must be simple names")
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.output.suffix != ".json":
        parser.error("--output must name a .json build receipt")
    return args


if __name__ == "__main__":
    try:
        print(build(arguments()))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
