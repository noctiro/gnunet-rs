"""Define the private RESOLVER lookups required of each desktop archive."""

from dataclasses import dataclass
import ipaddress
import socket

from foreground_log import observations, string_list


LOG = "resolver.jsonl"
LOOPBACKS = (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1"))


def normalized_hostname(name):
    return name.removesuffix(".").lower()


@dataclass(frozen=True)
class Lookup:
    loopback: ipaddress.IPv4Address | ipaddress.IPv6Address
    reverse: bool

    @property
    def family(self):
        return socket.AF_INET if self.loopback.version == 4 else socket.AF_INET6

    @property
    def record(self):
        return "PTR" if self.reverse else ("A" if self.loopback.version == 4 else "AAAA")

    @property
    def query(self):
        return str(self.loopback) if self.reverse else "localhost"

    @property
    def payload(self):
        return self.loopback.packed if self.reverse else self.query.encode("ascii") + b"\0"

    def response_status(self, observed, native, system):
        if observed == native:
            return "matched" if observed else "unavailable"
        # DNS-SD and DNS Client may have no DNS PTR where getnameinfo supplies an alias.
        if self.reverse and not observed and system in {"Darwin", "Windows"}:
            return "unavailable"
        return "mismatch"

    def valid_answer(self, answer):
        try:
            address = ipaddress.ip_address(answer)
        except ValueError:
            return self.reverse and bool(answer) and answer == normalized_hostname(answer)
        return not self.reverse and address.version == self.loopback.version and address.is_loopback

    def cli_result(self, returned, names):
        expected = sorted(names) if names else [self.query]
        if len(returned) != len(expected) or {normalized_hostname(name) for name in returned} != set(expected):
            return expected, "mismatch"
        return expected, "matched" if names else "numeric-fallback"


LOOKUPS = tuple(Lookup(loopback, reverse) for reverse in (False, True) for loopback in LOOPBACKS)


def validate(path, system):
    rows = observations(path, 64 * 1024)
    if len(rows) != sum(1 + lookup.reverse for lookup in LOOKUPS):
        raise ValueError(f"{path}: expected forward, reverse and packaged CLI observations for both families")
    rows = iter(rows)
    clients = {}
    forward_matched = False
    for lookup in LOOKUPS:
        row = next(rows)
        native, observed = row.get("native"), row.get("resolver")
        if (row.get("record") != lookup.record or row.get("query") != lookup.query
                or not string_list(native) or not string_list(observed)):
            raise ValueError(f"{path}: invalid {lookup.record} response observation for {lookup.query}")
        status = lookup.response_status(set(observed), set(native), system)
        if (status == "mismatch" or row.get("status") != status
                or not all(lookup.valid_answer(value) for value in (*native, *observed))):
            raise ValueError(f"{path}: {lookup.record} for {lookup.query} does not match the native response")
        if not lookup.reverse:
            forward_matched |= status == "matched"
            continue
        client = next(rows)
        returned = client.get("stdout")
        if (client.get("probe") != "gnunet-resolver" or client.get("query") != lookup.query
                or type(client.get("exit")) is not int or client["exit"] != 0 or not string_list(returned)):
            raise ValueError(f"{path}: invalid packaged Resolver CLI observation for {lookup.query}")
        expected, status = lookup.cli_result(returned, observed)
        if status == "mismatch" or client.get("expected") != expected or client.get("status") != status:
            raise ValueError(f"{path}: packaged Resolver CLI disagrees with the original PTR response for {lookup.query}")
        clients[lookup.query] = status
    if not forward_matched:
        raise ValueError(f"{path}: no native forward address was observed")
    return clients
