"""Verify the DNS traffic and CLI output of the private Resolver PTR fixture."""

from ipaddress import ip_address
import re
import struct

from statistics_watch_initial import require


QUERY_ADDRESSES = {"reverse-ipv4": "192.0.2.9", "reverse-ipv6": "2001:db8::9"}
LOOPBACK = "127.0.0.1"
MAX_EXCHANGES = 8
HEADER = struct.Struct("!6H")
PTR_IN = struct.pack("!HH", 12, 1)
PACKET_HEX = re.compile(r"(?:[0-9a-f]{2}){12,512}")


def wire_name(name):
    labels = name.encode("ascii").split(b".")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def packet(value):
    require(isinstance(value, str) and PACKET_HEX.fullmatch(value) is not None,
            "invalid captured PTR datagram encoding or size")
    return bytes.fromhex(value)


def check_exchange(exchange, question, target):
    require(isinstance(exchange, dict) and exchange.keys() == {"peer", "query_hex", "reply_hex"},
            "invalid captured PTR exchange fields")
    peer = exchange["peer"]
    require(isinstance(peer, list) and len(peer) == 2 and peer[0] == LOOPBACK
            and type(peer[1]) is int and 0 < peer[1] <= 65535,
            "recorded PTR sender is not on private loopback")
    request, response = packet(exchange["query_hex"]), packet(exchange["reply_hex"])
    identifier, flags, qd, an, ns, ar = HEADER.unpack_from(request)
    original_question = request[HEADER.size:]
    require(flags in (0, 0x0100) and (qd, an, ns, ar) == (1, 0, 0, 0)
            and original_question.lower() == question, "wrong recorded IN/PTR question")

    # The fixture replies with one PTR from the original question owner, using
    # a pointer to that question. Preserve its exact bytes, including case.
    answer = b"\xc0\x0c" + PTR_IN + struct.pack("!IH", 60, len(target)) + target
    expected = HEADER.pack(identifier, 0x8080 | flags, 1, 1, 0, 0) + original_question + answer
    require(response == expected, "recorded PTR reply does not match the original question and answer")


def check_query(query, role, checks):
    require(role in QUERY_ADDRESSES and query.get("address") == QUERY_ADDRESSES[role],
            "wrong address for the original Resolver PTR command")
    address = ip_address(query["address"])
    expected = query.get("expected_name")
    require(isinstance(expected, str)
            and re.fullmatch(rf"ptr{address.version}-[0-9a-f]{{24}}\.resolver\.test", expected) is not None,
            "wrong original Resolver PTR fixture name")
    exchanges = query.get("exchanges")
    require(isinstance(exchanges, list) and 0 < len(exchanges) <= MAX_EXCHANGES,
            "missing or excessive original Resolver PTR exchanges")
    question = wire_name(address.reverse_pointer) + PTR_IN
    target = wire_name(expected)
    for exchange in exchanges:
        check_exchange(exchange, question, target)
    exchange_check = checks.get(role + "-ptr-exchange", {})
    answer_check = checks.get(role + "-resolved-name", {})
    require(exchange_check.get("passed") is True and answer_check.get("passed") is True
            and answer_check.get("observation") == {"stdout_prefix": expected + "\n", "expected": expected},
            "original Resolver PTR checks do not match the captured answer")


def check_stdout(stdout, query):
    require(stdout == (query["expected_name"] + "\n").encode("ascii"),
            "original client output is not the expected single PTR name")
