#!/usr/bin/env python3
"""Compare the official SecretSharing public API with the native singleton service."""
import os
from pathlib import Path
import tempfile
import time

import build_secretsharing_singleton_client
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.identity import create_peer_key, parse_peer_line, write_peer_config
from daemon_compare.inputs import ReferenceBuild
from daemon_compare.processes import Harness, artifact, private_environment

PROFILE = "secretsharing_caller"
ACTORS = ("rust-service",)
SERVICE_READY = b"READY gnunet-service-secretsharing wire=0.29.1 listeners=bound ipc=admitting\n"
CLIENT_WINDOW_SECONDS = 30


CALLBACKS = (b"GENERATED callback=783 threshold=1 peers=1 local=0 original-index=0 peer=matched\n"
             b"ENCRYPTED public-api=yes plaintext-bytes=128 ciphertext-bytes=256\n"
             b"DECRYPTED callback=782 bytes=128 matched=yes original-share=yes\n"
             b"END passed=yes generated=yes encrypted=yes decrypted=yes reason=complete\n")


def caller_peer(path, roster):
    prefix = f"OPEN singleton roster={roster} peer=".encode("ascii")
    with path.open("rb") as stream:
        if stream.read(len(prefix)) != prefix:
            raise ValueError(f"unexpected {roster} caller opening")
        peer, _ = parse_peer_line(stream.readline(54))
        if stream.read(len(CALLBACKS) + 1) != CALLBACKS:
            raise ValueError(f"incomplete or unexpected {roster} caller transcript")
    return peer


def compare(output, row, reference, c_client, *, rust_service):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-ss-", dir="/tmp") as temp:
        runtime = Path(temp)
        private = private_environment(runtime)
        key = runtime / "peer.key"
        master = create_peer_key(key)
        config = output / "secretsharing.conf"
        write_peer_config(config, runtime, key, ("secretsharing",),
                          {"secretsharing-service-rust": {"COOPERATIVE_DECRYPTION": "NO"}})
        options = ["-c", config, "-L", "ERROR"]
        service_socket = runtime / "secretsharing.sock"
        with Harness(output, private, report=row) as harness:
            row["configuration"] = harness.record_configuration(config)
            service = harness.start("secretsharing", [rust_service, *options])
            harness.ready_owned_unix(service, service_socket, SERVICE_READY)

            peers = []
            for roster in ("empty", "explicit"):
                now = time.time_ns() // 1000
                deadline = now + CLIENT_WINDOW_SECONDS * 1_000_000
                logs = harness.command_logs(f"secretsharing-{roster}",
                                            [c_client, *options, roster, str(now), str(deadline)],
                                            timeout=CLIENT_WINDOW_SECONDS + 2, env=private | reference.environment)
                peers.append(caller_peer(logs.stdout, roster))
                harness.check(f"{roster}-generated-encrypted-and-decrypted", True)
            harness.check("same-configured-peer", peers[0] == peers[1])
            row["peer"] = peers[0].decode("ascii")
            harness.finish(service, require_stop=True)
            harness.check("secretsharing-socket-removed", not os.path.lexists(service_socket))
            harness.check("configuration-unchanged", harness.configurations_unchanged())
            harness.check("peer-key-unchanged", key.read_bytes() == master)


def run(args, report):
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    actors = {actor.replace("-", "_"): getattr(args, actor.replace("-", "_")).resolve(strict=True)
              for actor in ACTORS}
    probe_output = args.output / "c-client"
    c_client = build_secretsharing_singleton_client.build(reference, probe_output)
    receipt = probe_output / "build-result.json"
    report["c_client_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, {"c_client": c_client, **actors})
    with comparison_case(report["directions"], "C-to-Rust") as row:
        compare(args.output / "C-to-Rust", row, reference, c_client, **actors)
    inputs.verify()
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("SecretSharing C probe build receipt changed during comparison")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run,
                                     actors=ACTORS))
