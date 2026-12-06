"""Check UDP cache miss witnesses without binding a socket or launching GNUnet."""

from ipaddress import ip_address
from pathlib import Path
import socket
from struct import pack, unpack_from
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reference"))

from resolver_dns import ForwardDns, _Authority


_QUERY = bytes.fromhex("1234 0100 0001 0000 0000 0000")
_REPLY = bytes.fromhex("1234 8180 0001 0001 0000 0000")
_END = bytes.fromhex("0008 0005")
_SOURCE = ("127.0.0.1", 40123)


class Peer:
    def __init__(self, authority, upstream=True):
        self.authority = authority
        self.upstream = upstream
        self.names = []
        self.response = b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def settimeout(self, _):
        pass

    def shutdown(self, _):
        pass

    def sendall(self, data):
        size, message, forward, family, identifier = unpack_from("!HHii4s", data)
        if (size, message, forward) != (len(data), 4, 0) or self.response:
            raise AssertionError("invalid or overlapping IPC request")
        name = bytes(data[16:-1])
        self.names.append(name)
        if family == socket.AF_INET:
            kind, rdata = 1, ip_address("192.0.2.9").packed
        elif family == socket.AF_INET6:
            kind, rdata = 28, ip_address("2001:db8::9").packed
        else:
            raise AssertionError("expected an explicit address family")
        qname = b"".join(bytes([len(label)]) + label for label in name.split(b".")) + b"\0"
        question = qname + pack("!HH", kind, 1)
        if self.upstream:
            self.authority.respond(_QUERY + question, _SOURCE)
        self.response = pack("!HH", 8 + len(rdata), 5) + identifier + rdata + _END + identifier

    def recv_into(self, buffer):
        chunk = self.response[:len(buffer)]
        buffer[:len(chunk)] = chunk
        self.response = self.response[len(chunk):]
        return len(chunk)


class DnsWorkloadTest(unittest.TestCase):
    def setUp(self):
        self.udp = Mock()
        self.udp.sendto.side_effect = lambda answer, _peer: len(answer)
        self.authority = _Authority(self.udp)
        self.workload = ForwardDns(self.authority)

    def test_fresh_names_and_expected_dns_answers_for_both_families(self):
        first = Peer(self.authority)
        self.workload.ready(first, time.monotonic() + 2)
        self.assertEqual(len(first.names), 2)
        self.assertEqual(self.authority.replies, 2)
        for call, name, kind, address in zip(self.udp.sendto.call_args_list, first.names,
                                             (1, 28), ("192.0.2.9", "2001:db8::9"), strict=True):
            label = name.removesuffix(b".resolver.test")
            rdata = ip_address(address).packed
            question = bytes([len(label)]) + label + b"\x08resolver\x04test\0" + pack("!HH", kind, 1)
            self.assertEqual(call.args, (_REPLY + question + b"\xc0\x0c" + pack("!HHIH", kind, 1, 60, len(rdata))
                                         + rdata, _SOURCE))
        peers = [Peer(self.authority), Peer(self.authority)]
        with patch("resolver_dns.connect", side_effect=peers):
            report = self.workload.exercise(Path("resolver.sock"), warmup=2, operations=6, concurrency=2, timeout=2)
        all_names = [*first.names, *peers[0].names, *peers[1].names]
        self.assertEqual(len(set(all_names)), 10)
        self.assertEqual(report["udp_answers"], {"warmup": 2, "measured": 6})
        self.assertEqual(report["operations_completed"], 6)

    def test_rejects_an_ipc_answer_without_udp(self):
        with self.assertRaisesRegex(ValueError, "without a matching UDP"):
            self.workload.ready(Peer(self.authority, upstream=False), time.monotonic() + 2)
        self.assertEqual(self.authority.replies, 0)

    def test_rejects_unregistered_query_before_sending_reply(self):
        question = b"\x03bad\x04test\0\0\x01\0\x01"
        with self.assertRaisesRegex(ValueError, "unexpected or late"):
            self.authority.respond(_QUERY + question, _SOURCE)
        self.udp.sendto.assert_not_called()

    def test_requires_private_namespace_before_socket(self):
        with (patch("resolver_dns.require_private_dns", side_effect=ValueError("not private")),
              patch("resolver_dns.socket.socket") as open_socket):
            with self.assertRaisesRegex(ValueError, "not private"), ForwardDns.serve():
                self.fail("outside private namespace")
        open_socket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
