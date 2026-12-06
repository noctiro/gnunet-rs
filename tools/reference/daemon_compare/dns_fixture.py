"""Check the private DNS network and encode exact one-question exchanges."""

from pathlib import Path
from struct import Struct, pack

from daemon_compare.network import require_private_network


MAX_QUERY_BYTES = 512
HEADER = Struct("!6H")
NAMESERVER = "127.0.0.1"
RESOLV = Path("/etc/resolv.conf")


def require_private_dns():
    """Require a loopback-only network and an exact local resolver file."""
    network = require_private_network()
    expected = f"nameserver {NAMESERVER}\n".encode("ascii")
    with RESOLV.open("rb") as stream:
        if stream.read(len(expected) + 1) != expected:
            raise ValueError("comparison requires only the private loopback nameserver")
    return {**network, "nameserver": NAMESERVER}


def dns_name(name):
    return b"".join(bytes([len(label)]) + label for label in name.encode("ascii").split(b".")) + b"\0"


def question_bytes(query):
    if not HEADER.size < len(query) <= MAX_QUERY_BYTES:
        raise ValueError("unexpected DNS question length")
    _, flags, *counts = HEADER.unpack_from(query)
    if flags not in (0, 0x100) or counts != [1, 0, 0, 0]:
        raise ValueError("expected one standard DNS question")
    return query[HEADER.size:].lower()


def answer_one(query, question, rdata):
    if question_bytes(query) != question:
        raise ValueError("unexpected DNS question")
    identifier, flags = HEADER.unpack_from(query)[:2]
    # The answer owner points to QNAME. Its type and class match the question.
    answer = b"\xc0\x0c" + question[-4:] + pack("!IH", 60, len(rdata)) + rdata
    return HEADER.pack(identifier, 0x8080 | flags, 1, 1, 0, 0) + query[HEADER.size:] + answer
