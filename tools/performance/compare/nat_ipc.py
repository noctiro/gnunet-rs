"""Measure a fresh NAT registration through its exact manual address notification."""

from contextlib import nullcontext
from ipaddress import ip_address
import socket
from struct import Struct, pack
import sys

from daemon_compare.nat_contract import MANUAL_GLOBAL, SECTION
from ipc_workload import HEADER, connect, exercise as run_workload, read_exact, send


# Official NAT message numbers and fields from gnunet-wire's NAT codec.
_REGISTER, _ADDRESS_CHANGE = 1060, 1064
_REGISTER_FIELDS = Struct("!BBHH")
_CHANGE_FIELDS = Struct("!iI")
_ADDR_NOTIFICATIONS = 1
_ADD = 1
_SECTION = SECTION.encode("ascii") + b"\0"


def _sockaddr(endpoint, *, bsd, ipv6_family):
    host, port = endpoint.rsplit(":", 1)
    ip = ip_address(host.removeprefix("[").removesuffix("]"))
    port = pack("!H", int(port))
    if ip.version == 4:
        family, body = socket.AF_INET, port + ip.packed + bytes(8)
    else:
        family, body = ipv6_family, port + bytes(4) + ip.packed + bytes(4)
    # BSD sockaddr uses one length byte and one family byte. Linux uses a
    # native-endian family word. Ports and IP octets stay in network order.
    prefix = bytes((2 + len(body), family)) if bsd else pack("=H", family)
    return prefix + body


class Registration:
    def __init__(self, fixture):
        self.bsd = sys.platform == "darwin" or sys.platform.startswith("freebsd")
        abi = {"bsd": self.bsd, "ipv6_family": socket.AF_INET6}
        bound = _sockaddr(fixture.local, **abi)
        self.candidate = _sockaddr(fixture.candidate, **abi)
        if bound[:2] != self.candidate[:2]:
            raise ValueError("NAT fixture must register and advertise the same native family")
        fields = _REGISTER_FIELDS.pack(_ADDR_NOTIFICATIONS, socket.IPPROTO_UDP, len(_SECTION), 1)
        self.request = HEADER.pack(HEADER.size + len(fields) + len(bound) + len(_SECTION), _REGISTER)
        self.request += fields + bound + _SECTION

    def ready(self, peer, deadline):
        _Exchange(self).run(peer, 0, deadline)

    def exercise(self, endpoint, *, warmup, operations, concurrency, timeout, measurement=nullcontext):
        return run_workload(endpoint, make_exchange=lambda _: _Exchange(self).run, warmup=warmup,
                            operations=operations, concurrency=concurrency, timeout=timeout,
                            measurement=measurement, connector=connect, fresh_connections=True)


class _Exchange:
    def __init__(self, registration):
        self.registration = registration
        wanted = registration.candidate
        self.header = memoryview(bytearray(HEADER.size))
        self.reply = memoryview(bytearray(_CHANGE_FIELDS.size + len(wanted)))
        address = self.reply[_CHANGE_FIELDS.size:]
        # sockaddr_in's trailing sin_zero is padding. On BSD the official C
        # service can emit a zero sin_len in place of the native struct width.
        self.address = address[:8] if len(wanted) == 16 else address
        self.address_start = int(registration.bsd)
        self.expected = wanted[self.address_start:len(self.address)]

    def run(self, peer, _sequence, deadline):
        send(peer, self.registration.request, deadline)
        read_exact(peer, self.header, deadline)
        if HEADER.unpack(self.header) != (HEADER.size + len(self.reply), _ADDRESS_CHANGE):
            raise ValueError("NAT REGISTER did not return the expected ADDRESS_CHANGE frame")
        read_exact(peer, self.reply, deadline)
        if _CHANGE_FIELDS.unpack_from(self.reply) != (_ADD, MANUAL_GLOBAL):
            raise ValueError("NAT REGISTER did not add a manual global address")
        if ((self.registration.bsd and self.address[0] not in (0, len(self.registration.candidate)))
                or self.address[self.address_start:] != self.expected):
            raise ValueError("NAT REGISTER returned the wrong native endpoint")
