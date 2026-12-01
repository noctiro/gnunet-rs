#!/usr/bin/env python3
"""Compare normal official C and Rust NAT registration on private Linux IPC."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile

from build_reference import GIT_BUILD, POLICY, check_reference_config, recorded_source_state
from statistics_daemons import Harness, ROOT, artifact, digest, save

SECTION = "nat-interop"
LOCAL = "127.0.0.1:2086"
CANDIDATE = "127.0.0.1:31086"
# Official GNUNET_NAT_AC_GLOBAL | GNUNET_NAT_AC_MANUAL.
MANUAL_GLOBAL = 4 | 256
PEER_CREDENTIALS = struct.Struct("=iII")


def write_config(path, socket_path):
    runtime = socket_path.parent
    if any(char in str(runtime) for char in "\r\n"):
        raise ValueError("NAT configuration paths must fit on one line")
    path.write_text(f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
[nat]
UNIXPATH = {socket_path}
PORT = 0
HOSTNAME = localhost
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
ENABLE_IPSCAN = NO
ENABLE_UPNP = NO
USE_STUN = NO
[{SECTION}]
HOLE_EXTERNAL = {CANDIDATE}
""", encoding="utf-8")


def expected_notification(direction):
    return {
        "C-to-Rust": f"+ {CANDIDATE} ({MANUAL_GLOBAL})",
        "Rust-to-C": f"address add class={MANUAL_GLOBAL} candidate={CANDIDATE}; reachability unproven",
    }[direction]


def stop_owned(harness, owned):
    harness.finish(owned)
    harness.check(owned["row"]["name"] + "-stopped-on-request", owned["row"].get("stop_signal") == "SIGTERM")


def case(output, report, client, service, c_environment, direction):
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="gn-nat-") as temporary:
        runtime = Path(temporary)
        endpoint = runtime / "nat.sock"
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("GNUNET_", "XDG_", "LD_", "DYLD_", "LISTEN_"))}
        for name in ("HOME", "GNUNET_BASE_CONFIG", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                     "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
            directory = runtime / name.lower()
            directory.mkdir(mode=0o700)
            env[name] = str(directory)
        env["LC_ALL"] = "C"
        c_env = {**env, **c_environment}
        c_client = direction == "C-to-Rust"
        client_env, service_env = (c_env, env) if c_client else (env, c_env)
        harness = Harness(output, client_env)
        report.update(commands=harness.commands, checks=harness.checks, cleanup_errors=harness.cleanup_errors)
        config = output / "nat.conf"
        write_config(config, endpoint)
        report["configuration"] = artifact(config, output)
        harness.configurations[str(config)] = report["configuration"]
        options = ["-c", config, "-L", "ERROR"]
        try:
            daemon = harness.start("nat-service", [service, *options], env=service_env)
            harness.ready(daemon, endpoint)
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(0.1)
                peer.connect(str(endpoint))
                pid, uid, _ = PEER_CREDENTIALS.unpack(
                    peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size))
                harness.check("service-owns-listener", pid == daemon["process"].pid and uid == os.geteuid(),
                              {"pid": pid, "uid": uid})
            # A terminal makes the official C CLI flush each callback line.
            monitor = harness.start("nat-client", [client, *options, "--section", SECTION, "--in", LOCAL, "--udp"],
                                    watch=True)
            harness.watch_line(monitor, "manual-address-added", expected_notification(direction))
            stop_owned(harness, monitor)
            stop_owned(harness, daemon)
            harness.check("socket-removed", not os.path.lexists(endpoint))
            harness.check("configuration-unchanged", artifact(config, output) == report["configuration"])
        finally:
            harness.services.reverse()
            harness.cleanup()
        if harness.cleanup_errors:
            raise RuntimeError("NAT process cleanup failed")


def source_revision():
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def run(args, report):
    raw = args.reference.read_bytes()
    receipt = json.loads(raw)
    if (receipt.get("kind") != GIT_BUILD or receipt.get("status") != "passed"
            or receipt.get("source_unchanged") is not True or "nat" not in receipt):
        raise ValueError("expected the unmodified pinned Git C build with --with-nat")
    upstream = recorded_source_state(receipt)
    if upstream != receipt["upstream"]:
        raise ValueError("reference source changed since build")
    reference = receipt["nat"]
    inputs = [*reference["artifacts"].values(), *reference["libraries"], *receipt["libraries"],
              receipt["generated_config"], reference["generated_default_configuration"],
              {"path": Path(__file__).with_name("build_reference.py"), "sha256": receipt["builder_sha256"]},
              {"path": POLICY, "sha256": receipt["reference_policy_sha256"]}]
    for row in reference["artifacts"].values():
        inputs.append({"path": row["built_path"], "sha256": row["sha256"]})
    check_reference_config(Path(receipt["generated_config"]["path"]), upstream["tag"].removeprefix("v"))
    prefix = Path(receipt["prefix"])
    c_env = {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": str(prefix / "lib")}
    if receipt["runtime_environment"] != {**c_env, "DYLD_LIBRARY_PATH": str(prefix / "lib")}:
        raise ValueError("reference loader environment does not match the staged prefix")
    for row in inputs:
        if digest(row["path"]) != row["sha256"]:
            raise ValueError(f"reference artifact changed: {row['path']}")
    c_client, c_service = (Path(reference["artifacts"][name]["path"]) for name in ("client", "service"))
    rust_client, rust_service = (path.resolve(strict=True) for path in (args.rust_client, args.rust_service))
    actors = {"c_client": c_client, "c_service": c_service, "rust_client": rust_client, "rust_service": rust_service}
    if any(not os.access(path, os.X_OK) for path in actors.values()):
        raise ValueError("NAT participants must be executable")
    participants = {name: {"path": str(path), "sha256": digest(path)} for name, path in actors.items()}
    revision = source_revision()
    report.update(source_revision=revision, upstream=upstream, participants=participants,
                  reference_receipt_sha256=hashlib.sha256(raw).hexdigest())
    (args.output / "reference-build.json").write_bytes(raw)
    for direction, client, service in (("C-to-Rust", c_client, rust_service), ("Rust-to-C", rust_client, c_service)):
        observation = report["directions"][direction] = {"status": "failed"}
        try:
            case(args.output / direction, observation, client, service, c_env, direction)
            observation["status"] = "passed"
        except InterruptedError:
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            observation["failure"] = f"{type(error).__name__}: {error}"
    if (source_revision() != revision or recorded_source_state(receipt) != upstream
            or args.reference.read_bytes() != raw
            or any(digest(row["path"]) != row["sha256"] for row in (*inputs, *participants.values()))):
        raise ValueError("a NAT comparison input changed during the run")
    return all(row["status"] == "passed" for row in report["directions"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-client", "rust-service", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        parser.error("requires Linux Unix socket peer credentials")

    def interrupted(_signum, _frame):
        raise InterruptedError("NAT comparison interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    report = {"kind": "official-c-nat-registration", "schema": 1, "status": "failed", "directions": {}}
    try:
        if run(args, report):
            report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = f"{type(error).__name__}: {error}"
    finally:
        save(args.output / "result.json", report)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
