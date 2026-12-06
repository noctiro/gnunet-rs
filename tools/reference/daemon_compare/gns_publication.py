"""Observe delayed NAMESTORE rows and the installed publisher's two projections."""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from threading import Condition, Event

from . import gns_dht_wire as dht
from . import namestore_wire as ns
from .frame_relay import Direction, RelayAction, UnixFrameRelay


_CACHE_LOOKUP, _CACHE_LOOKUP_RESULT, _CACHE_WRITE, _CACHE_RESULT = 431, 432, 433, 434
_CACHE_BLOCK = 16
_CACHE_LOOKUP_LEN = 8 + 64
_WAIT = 10


@dataclass(frozen=True)
class Replacement:
    original: frozenset[ns.Record]
    committed: frozenset[ns.Record]


@dataclass
class CacheWrite:
    connection: int
    rid: int
    block: dht.BlockFingerprint
    acknowledged: bool = False
    lookup: int | None = None
    readback: bool = False

    def observe(self, connection, direction, kind, frame, *, verify):
        if direction is Direction.REPLY and kind == _CACHE_RESULT:
            _, _, rid, result = struct.unpack("!HHIi", frame)
            if (connection, rid) == (self.connection, self.rid):
                if result != 1:
                    raise ValueError("NAMECACHE did not acknowledge the new projection")
                self.acknowledged = True
        elif verify and direction is Direction.REQUEST and kind == _CACHE_LOOKUP:
            query, rid = _cache_lookup(frame)
            if query == self.block.key:
                if not self.acknowledged or connection != self.connection or self.lookup is not None:
                    raise ValueError("publisher did not read back on the acknowledged NAMECACHE connection")
                self.lookup = rid
        elif verify and direction is Direction.REPLY and kind == _CACHE_LOOKUP_RESULT:
            _, _, rid, expiration = struct.unpack_from("!HHIQ", frame)
            if connection == self.connection and rid == self.lookup:
                if expiration != self.block.expiration or _cache_block(frame) != self.block:
                    raise ValueError("NAMECACHE did not return the exact acknowledged projection")
                self.readback = True
                return True
        return False


def _cache_lookup(frame):
    if len(frame) != _CACHE_LOOKUP_LEN:
        raise ValueError("unexpected NAMECACHE lookup length")
    return frame[8:], struct.unpack_from("!I", frame, 4)[0]


def _cache_block(frame):
    return dht.block(memoryview(frame)[_CACHE_BLOCK:])


@dataclass
class DelayedRow:
    source: str
    labels: frozenset[bytes]
    replacement: Replacement | None = None
    stale_gate: Event = field(default_factory=Event)
    successor_gate: Event = field(default_factory=Event)
    stale: HeldRow | None = None
    lookup: tuple[int, int] | None = None
    authority: str | None = None
    resumed: bool = False
    successor: bool = False
    query: bytes | None = None
    writes: int = 0
    write: CacheWrite | None = None
    public_block: dht.BlockFingerprint | None = None
    public_lookup: tuple[int, dht.Lookup] | None = None
    public_result: bool = False

    @property
    def name(self):
        return f"{'replace' if self.replacement else 'withdraw'}-{self.source}"

    @property
    def acknowledged(self):
        return self.write is not None and self.write.acknowledged

    @property
    def cache_readback(self):
        return self.write is not None and self.write.readback

    def matches_stale(self, records):
        return records.has_private_relative and (
            self.replacement is None or _exact(records, self.replacement.original))

    def matches_successor(self, records):
        return (records.is_withdrawal if self.replacement is None
                else _exact(records, self.replacement.committed))

    def confirm_authority(self, reply):
        if self.replacement is not None:
            if reply.status is ns.LookupStatus.FOUND and self.matches_successor(reply.records):
                return "replaced"
        elif reply.status is ns.LookupStatus.ABSENT:
            return "absent"
        elif reply.status is ns.LookupStatus.FOUND and not reply.records:
            return "empty"
        raise ValueError(f"authority lookup did not confirm {self.name}")


@dataclass(frozen=True)
class HeldRow:
    connection: int
    rid: int
    scope: ns.Scope


def _exact(records, expected):
    return len(records) == len(expected) and frozenset(records.entries) == expected


@dataclass
class ReadbackRecovery:
    label: bytes
    records: frozenset[ns.Record]
    monitor: int
    old_inventory: int
    query: bytes | None = None
    scope: ns.Scope | None = None
    abandoned: CacheWrite | None = None
    refreshed: CacheWrite | None = None
    inventory: tuple[int, int] | None = None
    inventoried: bool = False
    inventory_ended: bool = False
    public_block: dht.BlockFingerprint | None = None
    public_lookup: tuple[int, dht.Lookup] | None = None
    public_result: bool = False

    @property
    def disconnected(self):
        return self.abandoned is not None and self.abandoned.readback

    def observe_namestore(self, connection, direction, kind, frame):
        if direction is Direction.REQUEST:
            if kind == ns.MONITOR_START:
                raise ValueError("ZONEMASTER restarted its monitor during NAMECACHE recovery")
            if kind == ns.ITERATION_START and self.disconnected:
                if connection <= self.old_inventory or self.inventory is not None:
                    raise ValueError("expected a new NAMESTORE inventory connection for NAMECACHE recovery")
                self.inventory = (connection, struct.unpack_from("!I", frame, 4)[0])
            return
        if kind == ns.ITERATION_END and self.inventory == (connection, struct.unpack_from("!I", frame, 4)[0]):
            self.inventory_ended = True
        if kind != ns.RECORD_RESULT:
            return
        if connection != self.monitor and (self.inventory is None or self.inventory[0] != connection):
            return
        row = ns.record_result(frame)
        if row.scope.label != self.label:
            return
        if not _exact(row.records, self.records):
            raise ValueError("NAMESTORE returned different records during NAMECACHE recovery")
        if connection == self.monitor:
            if self.scope is not None or self.query is None:
                raise ValueError("expected one original monitor row for the recovery label")
            self.scope = row.scope
        elif (connection, row.rid) != self.inventory or row.scope != self.scope or self.inventoried:
            raise ValueError("recovery inventory did not replay the original monitor row")
        else:
            self.inventoried = True

    def observe_cache(self, connection, direction, kind, frame):
        if direction is Direction.REQUEST and kind == _CACHE_WRITE:
            block = _cache_block(frame)
            if block.key != self.query:
                return None
            write = CacheWrite(connection, struct.unpack_from("!I", frame, 4)[0], block)
            if self.abandoned is None and self.scope is not None:
                self.abandoned = write
            elif (self.disconnected and self.inventoried and self.refreshed is None
                  and connection > self.abandoned.connection and block.expiration > self.abandoned.block.expiration):
                self.refreshed = write
            else:
                raise ValueError("NAMECACHE recovery did not write a fresh projection on a new connection")
            return None
        if self.refreshed is not None:
            self.refreshed.observe(connection, direction, kind, frame, verify=True)
        elif not self.disconnected and self.abandoned is not None:
            if self.abandoned.observe(connection, direction, kind, frame, verify=True):
                return RelayAction.DISCONNECT
        return None


class PublicationTrace:
    def __init__(self, runtime):
        self.runtime = runtime
        self._changed = Condition()
        self._monitor = None
        self._monitor_synced = False
        self._monitor_next = False
        self._inventory = None
        self._inventory_ended = False
        self._current = None
        self._recovery = None
        self._phases = {}
        self._dht_puts = 0

    def path(self, name):
        return self.runtime / f"trace-{name}.sock"

    def relays(self):
        for frontend, backend, observe in (
            ("namestore", "namestore", self._observe_namestore),
            ("publisher-cache", "namecache", self._observe_publisher_cache),
            ("gns-cache", "namecache", self._observe_gns_cache),
            ("dht", "dht", self._observe_dht),
            ("gns-dht", "dht", self._observe_reader_dht),
        ):
            yield UnixFrameRelay(self.path(frontend), self.runtime / f"{backend}.sock", observe, timeout=30)

    def delay(self, source, labels, *, replacement=None):
        phase = DelayedRow(source, frozenset(label.encode("ascii") for label in labels), replacement)
        with self._changed:
            if (self._recovery is not None or source not in ("inventory", "monitor")
                    or not phase.labels or phase.name in self._phases
                    or (self._current is not None and not self._current.acknowledged)):
                raise ValueError("invalid delayed GNS row sequence")
            if source == "inventory":
                self._monitor = self._inventory = None
                self._monitor_synced = self._monitor_next = False
                self._inventory_ended = False
            self._phases[phase.name] = self._current = phase
            return phase

    def recover_readback(self, label, records):
        with self._changed:
            if (self._recovery is not None or not self._monitor_synced or not self._monitor_next
                    or not self._inventory_ended or (self._current is not None and not self._current.public_result)):
                raise ValueError("NAMECACHE recovery needs an idle inventory and a live monitor")
            self._recovery = ReadbackRecovery(label.encode("ascii"), frozenset(records),
                                              self._monitor, self._inventory)
            return self._recovery

    def wait(self, reason, predicate):
        with self._changed:
            if not self._changed.wait_for(predicate, timeout=_WAIT):
                raise TimeoutError(f"GNS publication: did not observe {reason}")

    def wait_for_monitor(self):
        self.wait("monitor SYNC and credit", lambda: self._monitor_synced and self._monitor_next)

    def wait_for_inventory_end(self):
        self.wait("the end of the restarted inventory", lambda: self._inventory_ended)

    def _observe_namestore(self, connection, direction, kind, frame):
        with self._changed:
            if self._recovery is not None:
                self._recovery.observe_namestore(connection, direction, kind, frame)
                gate = None
            else:
                gate = self._namestore(connection, direction, kind, frame)
            self._changed.notify_all()
            return gate

    def _namestore(self, connection, direction, kind, frame):
        phase = self._current
        if direction is Direction.REQUEST:
            if kind == ns.MONITOR_START:
                self._monitor = connection
                self._monitor_synced = self._monitor_next = False
            elif kind == ns.ITERATION_START:
                self._inventory = connection
                self._inventory_ended = False
            elif kind == ns.MONITOR_NEXT and connection == self._monitor:
                self._monitor_next = True
            if phase is None or phase.stale is None:
                return None
            next_kind = ns.MONITOR_NEXT if phase.source == "monitor" else ns.ITERATION_NEXT
            if kind == ns.LOOKUP and phase.stale_gate.is_set() and not phase.successor_gate.is_set():
                request = ns.lookup_request(frame)
                if request.scope == phase.stale.scope:
                    if request.filter != 0 or phase.lookup is not None:
                        raise ValueError("expected one ordinary authority lookup for the held row")
                    phase.lookup = (connection, request.rid)
            elif kind == next_kind and connection == phase.stale.connection and phase.authority is not None:
                if phase.source == "monitor" or struct.unpack_from("!I", frame, 4)[0] == phase.stale.rid:
                    phase.resumed = True
            return None

        if kind == ns.MONITOR_SYNC and connection == self._monitor:
            self._monitor_synced = True
        elif kind == ns.ITERATION_END and connection == self._inventory:
            self._inventory_ended = True
        if phase is None:
            return None
        if kind == ns.LOOKUP_RESPONSE and phase.lookup is not None and connection == phase.lookup[0]:
            reply = ns.lookup_response(frame)
            if reply.rid != phase.lookup[1]:
                return None
            if reply.scope != phase.stale.scope:
                raise ValueError("authority reply does not match the original lookup")
            phase.authority = phase.confirm_authority(reply)

        if kind == ns.RECORD_RESULT:
            expected_connection = self._monitor if phase.source == "monitor" else self._inventory
            if connection == expected_connection and phase.stale is None:
                row = ns.record_result(frame)
                if row.scope.label in phase.labels and phase.matches_stale(row.records):
                    phase.stale = HeldRow(connection, row.rid, row.scope)
                    return phase.stale_gate
            elif connection == self._monitor and phase.stale is not None and not phase.successor:
                row = ns.record_result(frame)
                if row.scope == phase.stale.scope and phase.matches_successor(row.records):
                    phase.successor = True
                    return phase.successor_gate
        return None

    def _observe_gns_cache(self, _connection, direction, kind, frame):
        if direction is Direction.REQUEST and kind == _CACHE_LOOKUP:
            query, _ = _cache_lookup(frame)
            with self._changed:
                phase = self._recovery or self._current
                if phase is not None and phase.query is None and (self._recovery is not None or phase.stale is not None):
                    phase.query = query
                    self._changed.notify_all()

    def _observe_publisher_cache(self, connection, direction, kind, frame):
        with self._changed:
            action = None
            if self._recovery is not None:
                action = self._recovery.observe_cache(connection, direction, kind, frame)
            elif direction is Direction.REQUEST and kind == _CACHE_WRITE:
                block = _cache_block(frame)
                rid = struct.unpack_from("!I", frame, 4)[0]
                for phase in self._phases.values():
                    if block.key == phase.query:
                        phase.writes += 1
                        if phase.successor_gate.is_set() and phase.writes == 1:
                            phase.write = CacheWrite(connection, rid, block)
            else:
                for phase in self._phases.values():
                    if phase.write is not None:
                        phase.write.observe(connection, direction, kind, frame,
                                            verify=phase is self._current and phase.replacement is not None)
            self._changed.notify_all()
            return action

    def _observe_dht(self, _connection, direction, kind, frame):
        if direction is Direction.REQUEST and kind == dht.PUT:
            with self._changed:
                phase = self._recovery
                if phase is not None:
                    block = dht.publication(frame)
                    if block.key == phase.query:
                        expiration_floor = phase.abandoned.block.expiration if phase.disconnected else 0
                        self._record_put(phase, block, phase.refreshed, expiration_floor=expiration_floor)
                else:
                    self._dht_puts += 1
                    phase = self._current
                    if phase is not None and phase.replacement is not None and phase.successor_gate.is_set():
                        self._record_put(phase, dht.publication(frame), phase.write)

    def _record_put(self, phase, block, write, *, expiration_floor=0):
        if (write is None or not write.readback or block.key != phase.query or phase.public_block is not None
                or not expiration_floor < block.expiration < write.block.expiration
                or block.digest == write.block.digest):
            raise ValueError("DHT PUT did not follow the acknowledged mixed local projection")
        phase.public_block = block
        self._changed.notify_all()

    def _observe_reader_dht(self, connection, direction, kind, frame):
        if (direction, kind) not in ((Direction.REQUEST, dht.GET), (Direction.REPLY, dht.RESULT)):
            return
        with self._changed:
            phase = self._recovery or self._current
            if phase is None or phase.public_block is None:
                raise ValueError("DHT reader started before publication")
            if direction is Direction.REQUEST and kind == dht.GET:
                lookup = dht.lookup(frame)
                if lookup.key != phase.query or phase.public_lookup is not None:
                    raise ValueError("unexpected DHT-only GNS lookup")
                phase.public_lookup = (connection, lookup)
            elif direction is Direction.REPLY and kind == dht.RESULT:
                result = dht.lookup_result(frame)
                if phase.public_lookup != (connection, result.lookup) or result.block != phase.public_block:
                    raise ValueError("DHT result does not match the exact published block")
                phase.public_result = True
                self._changed.notify_all()

    def cache_writes(self, phase):
        with self._changed:
            return phase.writes

    def dht_puts(self):
        with self._changed:
            return self._dht_puts
