"""Probe two isolated DNS-over-TCP responders at the same IPv6 site address."""

import argparse
import errno
import ipaddress
import json
from pathlib import Path
import secrets
import shlex
import socket
import struct
import sys
import time


SITE_LOCAL = ipaddress.IPv6Network("fec0::/10")
# Darwin SDK <netinet6/in6.h>; the Python socket module may omit it.
DARWIN_IPV6_BOUND_IF = 125
DNS_HEADER = struct.Struct("!6H")
TCP_LENGTH = struct.Struct("!H")
REQUEST_FLAGS = 0x0100  # RD
ANSWER_FLAGS = 0x8500  # QR, AA, RD
TXT_IN = struct.pack("!HH", 16, 1)
QUESTION_SUFFIX = b"\x10gnunet-site-test\x07invalid\x00" + TXT_IN
QUESTION_POINTER = b"\xc0\x0c"
LABEL_BYTES = 16
MAX_MESSAGE = 512
RELAY_RECEIPT = "GNUNET_SITE_TCP_RELAY "
ROUTE_SOURCES = (
    "application_before_open", "application_after_open", "flow_before_open",
    "flow_after_open", "endpoint_interface", "address_scope", "url_zone", "configured_default",
)
RELAY_ERRORS = ("unsupported", "invalid_data", "network_unreachable", "timed_out", "io", "retirement")


def event(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


def site_address(text):
    try:
        address = ipaddress.IPv6Address(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if "%" in text or address not in SITE_LOCAL:
        raise argparse.ArgumentTypeError("use a literal fec0::/10 address without a %zone")
    return str(address)


def number_between(maximum, minimum=0):
    def convert(text):
        try:
            value = int(text)
        except ValueError as error:
            raise argparse.ArgumentTypeError("expected an integer") from error
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected {minimum} through {maximum}")
        return value

    return convert


def text_marker(text):
    if not 1 <= len(text) <= 255 or not text.isascii() or not text.isprintable():
        raise argparse.ArgumentTypeError("expected 1–255 printable ASCII characters")
    return text.encode("ascii")


def bind_interface(stream, name):
    if sys.platform != "darwin":
        if name is not None:
            raise OSError("--interface requires Darwin's IPV6_BOUND_IF")
        return 0
    option = getattr(socket, "IPV6_BOUND_IF", DARWIN_IPV6_BOUND_IF)
    index = 0
    if name is not None:
        index = socket.if_nametoindex(name)
        stream.setsockopt(socket.IPPROTO_IPV6, option, struct.pack("=I", index))
    (binding,) = struct.unpack("=I", stream.getsockopt(socket.IPPROTO_IPV6, option, 4))
    if binding != index:
        raise OSError(f"socket did not retain its interface binding: {name}")
    return binding


def make_query(transaction, token):
    question = bytes([LABEL_BYTES]) + token.encode("ascii") + QUESTION_SUFFIX
    return DNS_HEADER.pack(transaction, REQUEST_FLAGS, 1, 0, 0, 0) + question


def make_answer(query, marker):
    token_start = DNS_HEADER.size + 1
    token_end = token_start + LABEL_BYTES
    if (
        len(query) != token_end + len(QUESTION_SUFFIX)
        or DNS_HEADER.unpack_from(query)[1:] != (REQUEST_FLAGS, 1, 0, 0, 0)
        or query[DNS_HEADER.size] != LABEL_BYTES
        or query[token_end:] != QUESTION_SUFFIX
    ):
        raise ValueError("expected one fixture IN TXT question")
    token = query[token_start:token_end]
    if any(char not in b"0123456789abcdef" for char in token):
        raise ValueError("invalid fixture question token")
    answer = (
        query[:2]
        + struct.pack("!5H", ANSWER_FLAGS, 1, 1, 0, 0)
        + query[DNS_HEADER.size:]
        + QUESTION_POINTER
        + TXT_IN
        + struct.pack("!IHB", 0, len(marker) + 1, len(marker))
        + marker
    )
    return token.decode("ascii"), answer


def limit_until(stream, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("fixture deadline expired")
    stream.settimeout(remaining)


def read_exact(stream, length, deadline):
    result = bytearray(length)
    remaining = memoryview(result)
    while remaining:
        limit_until(stream, deadline)
        count = stream.recv_into(remaining)
        if not count:
            raise EOFError("peer closed a DNS-over-TCP message early")
        remaining = remaining[count:]
    return result


def read_message(stream, deadline):
    (size,) = TCP_LENGTH.unpack(read_exact(stream, TCP_LENGTH.size, deadline))
    if not DNS_HEADER.size <= size <= MAX_MESSAGE:
        raise ValueError(f"unexpected fixture DNS message length: {size}")
    return bytes(read_exact(stream, size, deadline))


def send_message(stream, message, deadline):
    limit_until(stream, deadline)
    stream.sendall(TCP_LENGTH.pack(len(message)) + message)


def serve(args):
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        bind_interface(listener, args.interface)
        listener.bind((args.address, args.port, 0, args.scope))
        listener.listen(4)
        marker = args.marker.decode("ascii")
        event("ready", listen=listener.getsockname(), interface=args.interface, marker=marker,
              reply_delay=args.reply_delay)
        while True:
            stream, peer = listener.accept()
            with stream:
                event("accept", peer=peer, marker=marker)
                token = None
                try:
                    request = read_message(stream, time.monotonic() + args.timeout)
                    token, answer = make_answer(request, args.marker)
                    event("question", peer=peer, token=token, marker=marker)
                    if args.reply_delay:
                        time.sleep(args.reply_delay)
                    send_message(stream, answer, time.monotonic() + args.timeout)
                except (OSError, EOFError, ValueError) as error:
                    event("refused", peer=peer, token=token, marker=marker, error=str(error))
                else:
                    event("answer", peer=peer, token=token, marker=marker)


def query(args):
    token = secrets.token_hex(LABEL_BYTES // 2)
    request = make_query(secrets.randbits(16), token)
    _, expected = make_answer(request, args.marker)
    target = (args.address, args.port, 0, args.scope)
    receipt = {"token": token, "target": target, "interface": args.interface, "scope": args.scope}
    stage = "socket"
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as stream:
            stage = "bind"
            receipt["binding"] = bind_interface(stream, args.interface)
            stage = "connect"
            event("connect", **receipt)
            deadline = time.monotonic() + args.timeout
            limit_until(stream, deadline)
            stream.connect(target)
            stage = "send"
            send_message(stream, request, deadline)
            stream.shutdown(socket.SHUT_WR)
            stage = "read"
            response = read_message(stream, deadline)
            stage = "verify"
            if response != expected:
                raise ValueError("DNS answer does not match the expected marker")
            stage = "close"
            limit_until(stream, deadline)
            if stream.recv(1):
                raise ValueError("extra data after the expected DNS answer")
    except (OSError, EOFError, ValueError) as error:
        if isinstance(error, OSError):
            if error.errno == errno.ETIMEDOUT:
                kind = "os_timeout"
            else:
                kind = "timeout" if isinstance(error, TimeoutError) else "os_error"
        elif isinstance(error, EOFError):
            kind = "eof"
        else:
            kind = "mismatch" if stage == "verify" else "invalid_response"
        event("failed", action="query", **receipt, stage=stage, kind=kind,
              errno=getattr(error, "errno", None), error=str(error))
        return 1
    event("matched", **receipt, marker=args.marker.decode("ascii"))
    return 0


def app_arguments(args):
    token = secrets.token_hex(LABEL_BYTES // 2)
    request = make_query(secrets.randbits(16), token)
    _, expected = make_answer(request, args.marker)
    print(shlex.join([
        "--gnunet-site-tcp", args.address, args.interface or "-", str(args.scope), token,
        (TCP_LENGTH.pack(len(request)) + request).hex(),
        (TCP_LENGTH.pack(len(expected)) + expected).hex(),
    ]))


def json_event(line, location):
    try:
        row = json.loads(line)
    except ValueError as error:
        raise ValueError(f"{location}: invalid JSON event") from error
    if not isinstance(row, dict):
        raise ValueError(f"{location}: expected a JSON event object")
    return row


def client_receipt(path):
    result = None
    connect = None
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            location = f"{path}:{number}"
            line = line.strip()
            if line.startswith("GNUNET_SITE_TCP "):
                _, token, *receipt = line.split()
                if not receipt:
                    raise ValueError(f"{location}: incomplete iOS receipt")
                name, *fields = receipt
                row = dict(field.split("=", 1) for field in fields)
                if len(row) != len(fields):
                    raise ValueError(f"{location}: duplicate client fields")
                for key in ("binding", "scope", "errno"):
                    if key in row:
                        row[key] = int(row[key])
                row.update(event=name, token=token)
            elif line.startswith("{"):
                row = json_event(line, location)
                if row.get("event") == "matched" and "marker" not in row:
                    raise ValueError(f"{location}: missing client marker")
            else:
                # devicectl prints its own launch and console messages.
                continue
            token = row.get("token")
            if (not isinstance(token, str) or len(token) != LABEL_BYTES
                    or any(char not in "0123456789abcdef" for char in token)):
                raise ValueError(f"{location}: invalid client token")
            if row.get("event") == "connect" and result is None and connect is None:
                connect = row
            elif row.get("event") in ("matched", "failed") and result is None:
                result = row
            else:
                raise ValueError(f"{location}: expected a single client attempt")
    if result is None or (connect is not None and any(
        connect.get(key) != result.get(key) for key in ("token", "binding", "scope")
    )):
        raise ValueError(f"{path}: no consistent client result")
    return result


def verify_responder(path, marker, token, required, optional_terminal=()):
    index = 0
    ready = False
    peer = None
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            location = f"{path}:{number}"
            row = json_event(line, location)
            if row.get("marker") != marker:
                raise ValueError(f"{location}: expected responder marker {marker!r}")
            name = row.get("event")
            if name == "ready" and not ready and index == 0:
                ready = True
                continue
            if index < len(required):
                allowed = (required[index],)
            elif index == len(required):
                allowed = optional_terminal
            else:
                allowed = ()
            if name not in allowed:
                raise ValueError(f"{location}: unexpected {name!r} on {marker}")
            if name == "accept":
                peer = row.get("peer")
                if peer is None:
                    raise ValueError(f"{location}: missing peer on {marker}")
            elif row.get("token") != token or row.get("peer") != peer:
                raise ValueError(f"{location}: query token or peer mismatch on {marker}")
            index += 1
    if index < len(required):
        raise ValueError(f"{path}: missing {required[index]!r} on {marker}")


def socket_error(client, stages, *, allow_os_timeout=False):
    if (client["event"] != "failed" or client.get("stage") not in stages
            or type(client.get("errno")) is not int or client["errno"] <= 0):
        return False
    return (client.get("kind") == "os_error"
            or (allow_os_timeout and client.get("kind") == "os_timeout"))


def verify_provider(path, route, error, token, marker, outcome):
    receipt = None
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            _, separator, fields = line.partition(RELAY_RECEIPT)
            if not separator:
                continue
            if receipt is not None:
                raise ValueError(f"{path}:{number}: expected exactly one site-local relay")
            pairs = [field.split("=", 1) for field in fields.split()]
            if any(len(pair) != 2 for pair in pairs):
                raise ValueError(f"{path}:{number}: malformed relay receipt")
            receipt = dict(pairs)
            if len(pairs) != len(receipt):
                raise ValueError(f"{path}:{number}: duplicate relay fields")
    if receipt is None:
        raise ValueError(f"{path}: no site-local relay receipt")
    flow = number_between(2**64 - 1, 1)(receipt.pop("flow", ""))
    index, source = route if route is not None else (0, "none")
    sent, received = 0, 0
    if outcome != "refusal":
        question = make_query(0, token)
        sent = len(question) + TCP_LENGTH.size
        if outcome == "matched":
            _, answer = make_answer(question, marker)
            received = len(answer) + TCP_LENGTH.size
    expected = {
        "interface": str(index), "source": source,
        "status": "completed" if outcome == "matched" else "failed",
        "error": error or "none", "sent": str(sent), "received": str(received),
    }
    if receipt != expected:
        raise ValueError(f"{path}: relay {flow} recorded {receipt}, expected {expected}")
    return flow


def verify(args):
    responders = [(text_marker(marker).decode("ascii"), Path(path))
                  for marker, path in args.responder]
    markers = {marker for marker, _ in responders}
    if len(responders) not in (1, 2) or len(markers) != len(responders):
        raise ValueError("supply one or two distinct responder markers and logs")
    if len(responders) == 2 and responders[0][1].samefile(responders[1][1]):
        raise ValueError("each responder needs its own log")
    forward_failure = args.expect_forward_failure is not None
    if forward_failure and len(responders) != 2:
        raise ValueError("post-forward failure requires both responder logs")
    expected_marker = args.expect_marker or args.expect_forward_failure
    selected = expected_marker.decode("ascii") if expected_marker is not None else None
    if selected is not None and selected not in markers:
        raise ValueError("expected marker is missing from the responder list")

    client = client_receipt(args.client)
    expected_binding = args.expect_client_binding
    expected_scope = args.expect_client_scope
    if ((expected_binding is None) != (expected_scope is None)
            or (args.provider is not None and expected_binding is None)):
        raise ValueError("supply both --expect-client-binding and --expect-client-scope")
    client_route = {}
    if expected_binding is not None:
        for field, expected in (("binding", expected_binding), ("scope", expected_scope)):
            actual = client.get(field)
            if type(actual) is not int or actual != expected:
                raise ValueError(f"client recorded {field} {actual!r}, expected {expected}")
            client_route[f"client_{field}"] = actual
    required = ()
    optional_terminal = ()
    if forward_failure:
        if (not socket_error(client, ("read",), allow_os_timeout=True)
                or client.get("operation", "recv") != "recv"):
            raise ValueError("expected an original socket error while reading the forwarded answer")
        required = ("accept", "question")
        optional_terminal = ("answer", "refused")
        outcome = "forward_failure"
    elif selected is not None:
        if client["event"] != "matched" or client.get("marker", selected) != selected:
            raise ValueError("client did not match the expected answer")
        required = ("accept", "question", "answer")
        outcome = "matched"
    else:
        if not socket_error(client, ("connect", "send", "read")):
            raise ValueError("expected an original socket error at connect, send or read")
        outcome = "refusal"
    for marker, path in responders:
        verify_responder(path, marker, client["token"],
                         required if marker == selected else (),
                         optional_terminal if marker == selected else ())
    if args.provider is not None:
        if len(responders) != 2:
            raise ValueError("provider qualification requires both responder logs")
        if (args.expect_route is None) != (outcome == "refusal"):
            raise ValueError("supply --expect-route for a submitted upstream only")
        if (args.expect_provider_error is None) != (outcome == "matched"):
            raise ValueError("supply --expect-provider-error for a failed relay only")
        route = None
        if args.expect_route is not None:
            index, source = args.expect_route
            if source not in ROUTE_SOURCES:
                raise ValueError(f"unknown route source {source!r}; expected one of {', '.join(ROUTE_SOURCES)}")
            route = (number_between(2**32 - 1, 1)(index), source)
        flow = verify_provider(args.provider, route, args.expect_provider_error, client["token"],
                               expected_marker, outcome)
        event("qualification_evidence_matched", token=client["token"], marker=selected,
              outcome=outcome, responders=[marker for marker, _ in responders], provider_flow=flow,
              **client_route)
        return
    if args.expect_route is not None or args.expect_provider_error is not None:
        raise ValueError("provider expectations require --provider")
    event("probe_evidence_matched", token=client["token"], marker=selected, outcome=outcome,
          responders=[marker for marker, _ in responders], **client_route)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    for action, run in (("serve", serve), ("query", query), ("app-arguments", app_arguments)):
        mode = modes.add_parser(action)
        mode.add_argument("address", type=site_address)
        mode.add_argument("marker", type=text_marker, help="server or expected DNS TXT value")
        mode.add_argument("--interface", help="Darwin interface to bind with IPV6_BOUND_IF")
        mode.add_argument("--scope", type=number_between(2**32 - 1), default=0,
                          help="destination or listen sockaddr scope, independent of binding")
        if action != "app-arguments":
            mode.add_argument("--port", type=number_between(65535, 1), default=53)
            mode.add_argument("--timeout", type=number_between(300, 1),
                              default=5 if action == "serve" else 15,
                              help=("seconds allowed to read one question or write one answer"
                                    if action == "serve" else "seconds allowed for the entire exchange"))
        if action == "serve":
            mode.add_argument("--reply-delay", type=number_between(300), default=0,
                              help="seconds to hold each validated question before answering")
        mode.set_defaults(run=run)
    mode = modes.add_parser("verify", help="compare one attempt's client, responder and provider logs")
    mode.add_argument("client", type=Path, help="macOS JSONL or the app's devicectl console output")
    mode.add_argument("--responder", nargs=2, metavar=("MARKER", "LOG"), action="append",
                      required=True, help="one responder's JSONL for this attempt")
    mode.add_argument("--provider", type=Path, help="provider diagnostics from the same attempt")
    mode.add_argument("--expect-client-binding", type=number_between(2**32 - 1),
                      help="client socket's bound interface index, or 0 when unbound")
    mode.add_argument("--expect-client-scope", type=number_between(2**32 - 1),
                      help="client's submitted destination scope, or 0 when unspecified")
    mode.add_argument("--expect-route", nargs=2, metavar=("INDEX", "SOURCE"),
                      help="required interface and route source for a submitted upstream")
    mode.add_argument("--expect-provider-error", choices=RELAY_ERRORS)
    expected = mode.add_mutually_exclusive_group(required=True)
    expected.add_argument("--expect-marker", type=text_marker)
    expected.add_argument("--expect-refusal", action="store_true")
    expected.add_argument("--expect-forward-failure", metavar="MARKER", type=text_marker,
                          help="the query reached this site before the application received a socket error")
    mode.set_defaults(run=verify)
    args = parser.parse_args()
    try:
        return args.run(args) or 0
    except (OSError, EOFError, ValueError, argparse.ArgumentTypeError) as error:
        event("failed", action=args.action, error=str(error))
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
