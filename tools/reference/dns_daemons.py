#!/usr/bin/env python3
"""Compare the official DNS pre-resolution API with the native DNS service."""
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time

import build_dns_client
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.configuration import configuration_text, unix_service_options
from daemon_compare.inputs import ReferenceBuild
from daemon_compare.network import require_private_network
from daemon_compare.processes import Harness, artifact, private_environment


PROFILE = "dns_caller"
HELPER_SOURCE = Path(__file__).resolve().with_name("dns") / "helper_bridge.py"
CLIENTS, REQUESTS = 4, 64
READY = (f"READY dns clients={CLIENTS} requests={REQUESTS} "
         "source=helper interception-setup=unacknowledged\n").encode("ascii")
QUESTION = b"\x07interop\x04test\x00\x00\x01\x00\x01"
ANSWER = bytes.fromhex("c00c 0001 0001 0000003c 0004 c000022c")
DNS_HELPER, IPV4, UDP = 214, 0x0800, 17
MQ_PI = struct.Struct("!HHHH")
CLIENT, SERVER = (socket.inet_aton(ip) for ip in ("192.0.2.10", "192.0.2.53"))
CLIENT_PORT, DNS_PORT = 51783, 53
FIRST_ID, ATTEMPTS, RETRY = 0x4700, 32, 0.2
REPLY_BYTES = MQ_PI.size + 20 + 8 + 12 + len(QUESTION) + len(ANSWER)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for word, in struct.iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def pseudoheader(source, target, length):
    return struct.pack("!4s4sxBH", source, target, UDP, length)


def query_frame(query_id):
    dns = struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0) + QUESTION
    udp = struct.pack("!4H", CLIENT_PORT, DNS_PORT, len(dns) + 8, 0) + dns
    udp_sum = checksum(pseudoheader(CLIENT, SERVER, len(udp)) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", udp_sum) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 0, 0, 64, UDP, 0, CLIENT, SERVER)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return MQ_PI.pack(MQ_PI.size + len(ip) + len(udp), DNS_HELPER, 0, IPV4) + ip + udp


def reply_id(frame, attempts):
    if len(frame) != REPLY_BYTES or MQ_PI.unpack_from(frame) != (len(frame), DNS_HELPER, 0, IPV4):
        raise ValueError("expected one official IPv4 DNS helper frame")
    ip = frame[MQ_PI.size:MQ_PI.size + 20]
    segment = frame[MQ_PI.size + 20:]
    if (ip[0] != 0x45 or ip[9] != UDP or len(ip) + len(segment) != struct.unpack_from("!H", ip, 2)[0]
            or struct.unpack_from("!H", ip, 6)[0] & 0xBFFF or ip[12:] != SERVER + CLIENT or checksum(ip)):
        raise ValueError("expected a complete UDP/IP reply with reversed original addresses")
    source, target, length, check = struct.unpack_from("!4H", segment)
    if ((source, target, length) != (DNS_PORT, CLIENT_PORT, len(segment)) or not check
            or checksum(pseudoheader(SERVER, CLIENT, length) + segment)):
        raise ValueError("expected reversed UDP ports and a valid checksum")
    dns = segment[8:]
    query_id = struct.unpack_from("!H", dns)[0]
    expected = struct.pack("!5H", 0x8180, 1, 1, 0, 0) + QUESTION + ANSWER
    if not FIRST_ID <= query_id < FIRST_ID + attempts or dns[2:] != expected:
        raise ValueError("DNS reply does not match an injected query and the C client's answer")
    return query_id


def observe_reply(peer, transmitted, client):
    frame = bytearray()
    # INIT has no acknowledgment. Every retry uses a distinct DNS ID so even a
    # delayed response can be correlated without a fixed registration sleep.
    for attempt in range(1, ATTEMPTS + 1):
        if client.poll() is not None:
            raise ValueError("official DNS client exited before helper output")
        packet = query_frame(FIRST_ID + attempt - 1)
        peer.settimeout(RETRY)
        peer.sendall(packet)
        transmitted.write(packet)
        deadline = time.monotonic() + RETRY
        while (remaining := deadline - time.monotonic()) > 0:
            peer.settimeout(remaining)
            try:
                chunk = peer.recv(REPLY_BYTES + 1 - len(frame))
            except TimeoutError:
                break
            if not chunk:
                raise ValueError("production helper pipes closed before a DNS reply")
            frame.extend(chunk)
            if len(frame) >= REPLY_BYTES:
                return attempt, bytes(frame)
    raise ValueError("the bounded helper queries produced no DNS reply")


def write_config(config, runtime, helper):
    settings = {
        "PATHS": {"GNUNET_HOME": runtime, "GNUNET_USER_RUNTIME_DIR": runtime},
        "dns": unix_service_options(runtime / "dns.sock") | {"DNS_EXIT": "127.0.0.1", "SKIP_ROUTING_SETUP": "YES"},
        "dns-rust": {"HELPER_BINARY": helper, "MAX_CLIENTS": CLIENTS, "MAX_REQUESTS": REQUESTS,
                     "SHUTDOWN_GRACE": "3 s"},
        "statistics": {"DISABLE": "YES"},
    }
    config.write_text(configuration_text(settings), encoding="utf-8")


def compare(output, row, reference, c_client, rust_service):
    python = os.fsencode(Path(sys.executable).resolve(strict=True))
    if any(chr(byte).isspace() for byte in python):
        raise ValueError("DNS helper fixture requires a Python executable path without spaces")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-dns-", dir="/tmp") as temp:
        runtime = Path(temp)
        env = private_environment(runtime)
        config, helper, service_socket = output / "dns.conf", runtime / "helper", runtime / "dns.sock"
        options = ["-c", config, "-L", "ERROR"]
        fixture = b"#!" + python + b"\n" + HELPER_SOURCE.read_bytes()
        helper.write_bytes(fixture)
        helper.chmod(0o700)
        write_config(config, runtime, helper)
        with socket.socket(socket.AF_UNIX) as listener, Harness(output, env, report=row) as harness:
            listener.bind(str(helper.with_name("helper.sock")))
            listener.listen(1)
            listener.settimeout(2)
            row["helper_fixture"] = harness.retain_bytes("helper-bridge.py", fixture)
            row["configuration"] = harness.record_configuration(config)
            service = harness.start("dns", [rust_service, *options], manages_children=True)
            harness.ready_owned_unix(service, service_socket, READY)
            peer, _ = listener.accept()
            with peer:
                client = harness.start("dns-client", [c_client, *options], env=env | reference.environment)
                sent = output / "helper-queries.bin"
                try:
                    with sent.open("xb") as transmitted:
                        attempts, frame = observe_reply(peer, transmitted, client["process"])
                finally:
                    if sent.is_file():
                        row["helper_queries"] = artifact(sent, output)
                row["helper_reply"] = harness.retain_bytes("helper-reply.bin", frame)
                query_id = reply_id(frame, attempts)
                harness.check("helper-correlated-dns-reply", True, {"id": query_id, "sent": attempts})
                harness.finish(client, require_stop=True)
                expected = f"ANSWERED pre-resolution id={query_id:04x}\n".encode("ascii")
                with client["out_path"].open("rb") as transcript:
                    harness.check("public-api-answered-query", transcript.read(len(expected) + 1) == expected)
                harness.finish(service, require_stop=True)
                peer.settimeout(2)
                harness.check("helper-connection-closed", peer.recv(1) == b"")
            harness.check("dns-socket-removed", not os.path.lexists(service_socket))
            harness.check("configuration-unchanged", harness.configurations_unchanged())
            harness.check("helper-fixture-unchanged", helper.read_bytes() == fixture
                          and artifact(output / row["helper_fixture"]["path"], output) == row["helper_fixture"])


def run(args, report):
    report["network"] = require_private_network()
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    rust_service = args.rust_service.resolve(strict=True)
    c_client = build_dns_client.build(reference, args.output / "c-client")
    receipt = c_client.with_name("build-result.json")
    report["c_client_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, {"c_client": c_client, "rust_service": rust_service})
    with comparison_case(report["directions"], "C-to-Rust") as row:
        compare(args.output / "C-to-Rust", row, reference, c_client, rust_service)
    inputs.verify()
    if artifact(receipt, args.output) != report["c_client_build"]:
        raise ValueError("DNS C probe build receipt changed during comparison")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, actors=("rust-service",)))
