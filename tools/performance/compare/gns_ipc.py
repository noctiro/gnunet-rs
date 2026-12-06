"""Check address answers from the official GNS lookup interface."""
import base64
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from struct import Struct
import time

from daemon_compare.gns_delegation_contract import typed_zone_key
from daemon_compare.identity import TO_RFC4648
from ipc_workload import HEADER, connect, read_exact, remaining, send


# The official GNS service frames are defined by src/service/gns/gns.h.
_LOOKUP, _RESULT = 500, 501
_NO_DHT = 1
_DEFAULT_DEPTH = 128
_REQUEST = Struct("!IHHII")
_REPLY = Struct("!II")
_RECORD = Struct("!QHHI")
_RID = Struct("!I")
A, AAAA = 1, 28
_RECORD_BYTES = 32  # Canonical power-of-two padding of one 4 or 16 byte address.


def edkey_wire(line):
    key = typed_zone_key(line, "EDKEY").encode("ascii").translate(TO_RFC4648)
    return base64.b32decode(key + b"======")


@dataclass(frozen=True)
class Address:
    name: bytes
    value: IPv4Address | IPv6Address

    @property
    def kind(self):
        return "A" if self.value.version == 4 else "AAAA"

    @property
    def record_type(self):
        return A if self.value.version == 4 else AAAA


class Session:
    """Reuse bounded reply storage and a request template per fixture address."""

    def __init__(self, zone, addresses):
        self.zone = zone
        self.addresses = tuple(
            (address.record_type, address.value.packed,
             self._request(zone, address.name, address.record_type))
            for address in addresses
        )
        reply_bytes = memoryview(bytearray(HEADER.size + _REPLY.size + _RECORD_BYTES))
        self.header = reply_bytes[:HEADER.size]
        self.prefix = reply_bytes[HEADER.size:HEADER.size + _REPLY.size]
        self.record = reply_bytes[HEADER.size + _REPLY.size:]
        self.rid = 0

    @staticmethod
    def _request(zone, name, kind):
        # An explicit root and NO_DHT restrict both direct lookups and all
        # steps of a delegated lookup to the local fixture.
        fixed = _REQUEST.pack(0, _NO_DHT, _DEFAULT_DEPTH, kind, len(zone))
        total = HEADER.size + len(fixed) + len(zone) + len(name) + 1
        return bytearray(HEADER.pack(total, _LOOKUP) + fixed + zone + name + b"\0")

    def _lookup(self, peer, request, deadline):
        self.rid += 1
        _RID.pack_into(request, HEADER.size, self.rid)
        send(peer, request, deadline)
        read_exact(peer, self.header, deadline)
        extent, kind = HEADER.unpack(self.header)
        base = HEADER.size + _REPLY.size
        if kind != _RESULT or extent not in (base, base + _RECORD_BYTES):
            raise ValueError("GNS lookup returned an unexpected frame type or length")
        read_exact(peer, self.prefix, deadline)
        rid, count = _REPLY.unpack(self.prefix)
        if rid != self.rid or count != int(extent > base):
            raise ValueError("GNS lookup returned an unexpected request ID or record count")
        if count:
            read_exact(peer, self.record, deadline)
        return bool(count)

    def lookup(self, peer, index, deadline):
        record_type, value, request = self.addresses[index]
        if not self._lookup(peer, request, deadline):
            return False
        expiration, size, _flags, answer_type = _RECORD.unpack_from(self.record)
        start, end = _RECORD.size, _RECORD.size + len(value)
        if (not expiration or answer_type != record_type or size != len(value)
                or self.record[start:end] != value or any(self.record[end:])):
            raise ValueError("GNS returned an unexpected address record")
        return True

    def check_missing(self, peer, name, deadline):
        if self._lookup(peer, self._request(self.zone, name, A), deadline):
            raise ValueError(f"absent GNS fixture name returned an address: {name!r}")


def require_missing(endpoint, zone, names, deadline):
    session = Session(zone, ())
    with connect(endpoint, deadline) as peer:
        for name in names:
            session.check_missing(peer, name, deadline)


def wait_for_publication(endpoint, zone, addresses, deadline):
    # Empty results are allowed only before the initial local publication.
    checked = set()
    with connect(endpoint, deadline) as peer:
        session = Session(zone, addresses)
        while len(checked) != len(addresses):
            for index in range(len(addresses)):
                if index not in checked and session.lookup(peer, index, deadline):
                    checked.add(index)
            if len(checked) < len(addresses):
                time.sleep(min(.05, remaining(deadline)))


def worker_factory(zone, addresses):
    def worker(index):
        session = Session(zone, addresses)

        def exchange(peer, sequence, deadline):
            slot = (index + sequence - 1) % len(addresses)
            if not session.lookup(peer, slot, deadline):
                raise ValueError("published GNS fixture address disappeared during load")

        return exchange

    return worker
