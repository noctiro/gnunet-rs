"""Answer only the two private PTR questions used by the standalone RESOLVER comparison."""
from functools import partial
from ipaddress import ip_address
import secrets
import socket
import struct
import time

from daemon_compare.dns_fixture import MAX_QUERY_BYTES, NAMESERVER, answer_one, dns_name, require_private_dns

ADDRESSES = (ip_address("192.0.2.9"), ip_address("2001:db8::9"))
PTR_IN = struct.pack("!HH", 12, 1)


def serve(sock, address, target, exchanges, process, deadline):
    question = dns_name(address.reverse_pointer) + PTR_IN
    rdata = dns_name(target)
    while process.poll() is None and time.monotonic() < deadline:
        try:
            packet, peer = sock.recvfrom(MAX_QUERY_BYTES + 1)
        except socket.timeout:
            continue
        if len(exchanges) >= 8 or peer[0] != NAMESERVER:
            raise ValueError("unexpected traffic at the private PTR listener")
        record = {"peer": list(peer), "query_hex": packet.hex()}
        exchanges.append(record)
        answer = answer_one(packet, question, rdata)
        if sock.sendto(answer, peer) != len(answer):
            raise OSError("incomplete private DNS datagram")
        record["reply_hex"] = answer.hex()


def check_queries(harness, report, command, run_command):
    require_private_dns()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((NAMESERVER, 53))
        return exchange_queries(harness, report, command, run_command, sock)


def exchange_queries(harness, report, command, run_command, sock):
    observations = report["queries"] = []
    sock.settimeout(.05)
    for address in ADDRESSES:
        target = f"ptr{address.version}-{secrets.token_hex(12)}.resolver.test"
        name = f"reverse-ipv{address.version}"
        exchanges = []
        result = {"command": name, "address": str(address), "expected_name": target, "exchanges": exchanges}
        observations.append(result)
        logs = run_command(name, [*command, "-r", str(address)], result,
                           while_running=partial(serve, sock, address, target, exchanges))
        harness.check(name + "-ptr-exchange", bool(exchanges) and all("reply_hex" in e for e in exchanges))
        expected = target.encode("ascii") + b"\n"
        with logs.stdout.open("rb") as stream:
            stdout = stream.read(len(expected) + 1)
        harness.check(name + "-resolved-name", stdout == expected,
                      {"stdout_prefix": stdout.decode(errors="replace"), "expected": target})
    return len(observations), sum(len(row["exchanges"]) for row in observations)
