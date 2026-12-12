"""Observe publications for one key across two normal DHT peers and a cold restart."""

from enum import Enum, auto
import json
from threading import Condition

from . import gns_dht_wire as wire
from .frame_relay import Direction
from .unix_credentials import PeerCredentials, linux_peer_credentials as peer_credentials


MAX_WITNESS_BYTES = 1024 * 1024
_MAX_EVENTS = 128
_WITNESS_START = {1: b'{"schema":1,"events":[', 2: b'{"schema":2,"events":['}
_WITNESS_END = b']}'
_RELAYS = frozenset(("source", "warm", "cold"))


class Round(Enum):
    ISOLATED = auto()
    CONNECTED = auto()


class PeerTrace:
    def __init__(self, *, with_credentials=False):
        self._changed = Condition()
        self.schema = 2 if with_credentials else 1
        self.published_key = None
        self.published_blocks = set()
        self.warm_hops = None
        self.source_hops = None
        self.round = None
        self.lookups = set()
        self.local_get = False
        self.result = None
        self._monitored_blocks = set()
        self.connections = {}
        self.frames = []
        self._events = []
        self._witness_size = len(_WITNESS_START[self.schema]) + len(_WITNESS_END)

    def _record(self, event):
        encoded = json.dumps(event, separators=(",", ":")).encode("ascii")
        size = self._witness_size + len(encoded) + bool(self._events)
        if len(self._events) == _MAX_EVENTS or size > MAX_WITNESS_BYTES:
            raise ValueError("GNS peer witness exceeds its event or byte limit")
        self._events.append(encoded)
        self._witness_size = size

    def connection_observer(self, relay):
        """Capture the actual client and backend credentials before forwarding frames."""
        if self.schema == 1:
            return None

        def connected(connection, frontend, backend):
            self.open_connection(relay, connection, peer_credentials(frontend), peer_credentials(backend))

        return connected

    def open_connection(self, relay, connection, client, backend):
        with self._changed:
            if (self.schema != 2 or relay not in _RELAYS or not _valid_connection(connection)
                    or (relay, connection) in self.connections):
                raise ValueError("invalid or duplicate GNS relay connection")
            peers = (_checked_credentials(client), _checked_credentials(backend))
            self._record(("open", relay, connection, *peers))
            self.connections[relay, connection] = peers
            self._changed.notify_all()

    def _require_connection(self, relay, connection):
        if not _valid_connection(connection):
            raise ValueError("invalid GNS peer relay connection ID")
        if self.schema == 2 and (relay, connection) not in self.connections:
            raise ValueError("GNS peer frame has no original relay connection")

    def _record_frame(self, relay, connection, direction, kind, frame):
        self._record((relay, connection, direction.name, frame.hex()))
        self.frames.append((relay, connection, direction, kind))
        self._changed.notify_all()

    @property
    def monitored_result(self):
        return self.result in self._monitored_blocks

    def _require_complete(self):
        if (self.round is not Round.CONNECTED or self.result not in self.published_blocks
                or not self.warm_hops or not self.source_hops or not self.local_get
                or not self.monitored_result):
            raise ValueError("incomplete GNS peer witness")

    def witness_bytes(self):
        """Freeze the completed witness after all three relays have stopped."""
        with self._changed:
            self._require_complete()
            return _WITNESS_START[self.schema] + b",".join(self._events) + _WITNESS_END

    def wait(self, reason, predicate):
        with self._changed:
            if not self._changed.wait_for(predicate, timeout=12):
                raise TimeoutError(f"GNS peers: did not observe {reason}")

    def begin(self, round_):
        with self._changed:
            transitions = ((None, Round.ISOLATED), (Round.ISOLATED, Round.CONNECTED))
            if (self.warm_hops is None
                    or (self.round is Round.ISOLATED and (not self.lookups or not self.local_get))
                    or (self.round, round_) not in transitions):
                raise ValueError("invalid GNS peer lookup order")
            self._record(("begin", round_.name))
            self.round = round_
            self.lookups.clear()
            self.local_get = False

    def source(self, connection, direction, kind, frame):
        with self._changed:
            self._require_connection("source", connection)
            if direction is Direction.REQUEST and kind == wire.PUT:
                block = wire.publication(frame)
                if self.round is not None or self.published_key not in (None, block.key):
                    raise ValueError("source submitted a different or late GNS block")
                self.published_key = block.key
                self.published_blocks.add(block)
            elif direction is Direction.REPLY and kind == wire.MONITOR_PUT and self.round is not None:
                raise ValueError("source observed a late GNS PUT")
            elif direction is Direction.REPLY and kind == wire.MONITOR_GET:
                key, hops = wire.monitored_get(frame)
                if key != self.published_key:
                    return
                if self.round is not Round.CONNECTED or not hops:
                    raise ValueError("unexpected GNS GET at the publication source")
                if self.source_hops is None:
                    self.source_hops = hops
            else:
                return
            self._record_frame("source", connection, direction, kind, frame)

    def warm_reader(self, connection, direction, kind, frame):
        if direction is Direction.REPLY and kind == wire.MONITOR_PUT:
            block, hops = wire.monitored_put(frame)
            with self._changed:
                self._require_connection("warm", connection)
                if self.round is not None or block not in self.published_blocks or not hops:
                    raise ValueError("requester did not receive the source GNS PUT over the network")
                if self.warm_hops is None:
                    self.warm_hops = hops
                self._record_frame("warm", connection, direction, kind, frame)

    def cold_reader(self, connection, direction, kind, frame):
        with self._changed:
            self._require_connection("cold", connection)
            if self.published_key is None:
                raise ValueError("restarted requester observed before the original GNS PUT")
            if direction is Direction.REQUEST and kind == wire.GET:
                lookup = wire.lookup(frame)
                if self.round is None or lookup.key != self.published_key or len(self.lookups) >= 8:
                    raise ValueError("unexpected GNS lookup at the restarted requester")
                self.lookups.add((connection, lookup))
            elif direction is Direction.REPLY and kind == wire.MONITOR_GET:
                key, hops = wire.monitored_get(frame)
                if key != self.published_key or hops != 0:
                    return
                if self.round is None:
                    raise ValueError("restarted requester emitted a GET before its lookup phase")
                self.local_get = True
            elif ((direction is Direction.REPLY and kind == wire.MONITOR_PUT)
                  or (direction is Direction.REQUEST and kind == wire.PUT)):
                raise ValueError("the restarted requester received a new copy by PUT")
            elif direction is Direction.REPLY and kind == wire.MONITOR_RESULT:
                block = wire.monitored_result(frame)
                if self.round is not Round.CONNECTED or block not in self.published_blocks:
                    raise ValueError("the restarted requester observed an unexpected GNS result")
                self._monitored_blocks.add(block)
            elif direction is Direction.REPLY and kind == wire.RESULT:
                result = wire.lookup_result(frame)
                if (self.round is not Round.CONNECTED or (connection, result.lookup) not in self.lookups
                        or result.block not in self.published_blocks):
                    raise ValueError("GNS result is not the exact block from the connected lookup")
                if not self.monitored_result:
                    self.result = result.block
            else:
                return
            self._record_frame("cold", connection, direction, kind, frame)


def _valid_connection(connection):
    return type(connection) is int and 0 < connection <= 0xffffffff


def _checked_credentials(values):
    if (not isinstance(values, (list, PeerCredentials)) or len(values) != 3
            or any(type(value) is not int for value in values)
            or not 0 < values[0] <= 0x7fffffff
            or any(not 0 <= value < 0xffffffff for value in values[1:])):
        raise ValueError("invalid GNS relay peer credentials")
    return PeerCredentials(*values)


def replay_witness(raw, *, require_credentials=False):
    """Recheck the frozen original relay frames through the live observer."""
    if len(raw) > MAX_WITNESS_BYTES:
        raise ValueError("GNS peer witness exceeds its byte limit")
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid GNS peer witness JSON") from error
    if (not isinstance(document, dict) or document.keys() != {"schema", "events"}
            or type(document["schema"]) is not int or document["schema"] not in _WITNESS_START
            or not isinstance(document["events"], list) or len(document["events"]) > _MAX_EVENTS):
        raise ValueError("invalid GNS peer witness structure")
    if require_credentials and document["schema"] != 2:
        raise ValueError("GNS peer witness lacks Unix relay credentials")
    trace = PeerTrace(with_credentials=document["schema"] == 2)
    observers = {"source": trace.source, "warm": trace.warm_reader, "cold": trace.cold_reader}
    for index, event in enumerate(document["events"], 1):
        if not isinstance(event, list) or not event or not isinstance(event[0], str):
            raise ValueError("invalid GNS peer witness event")
        if event[0] == "begin":
            if len(event) != 2 or not isinstance(event[1], str) or event[1] not in Round.__members__:
                raise ValueError("invalid GNS peer witness phase")
            trace.begin(Round[event[1]])
        elif event[0] == "open":
            if len(event) != 5 or not isinstance(event[1], str):
                raise ValueError("invalid GNS peer witness connection event")
            trace.open_connection(*event[1:])
        else:
            if (len(event) != 4 or event[0] not in observers or type(event[1]) is not int
                    or not isinstance(event[2], str) or event[2] not in Direction.__members__
                    or not isinstance(event[3], str) or len(event[3]) > 2 * 0xffff):
                raise ValueError("invalid GNS peer witness frame event")
            relay, connection, direction, encoded = event
            frame = bytes.fromhex(encoded)
            if len(frame) < 4 or int.from_bytes(frame[:2], "big") != len(frame):
                raise ValueError("invalid GNS peer witness frame extent")
            kind = int.from_bytes(frame[2:4], "big")
            observers[relay](connection, Direction[direction], kind, frame)
        if len(trace._events) != index:
            raise ValueError("unexpected GNS peer witness event")
    trace._require_complete()
    return trace
