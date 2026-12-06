"""Check fan-out verification, subscription readiness and failure cleanup."""

from contextlib import contextmanager
from pathlib import Path
import struct
from threading import Lock
import time
import unittest
from unittest.mock import patch

import statistics_watch as watch


class Peer:
    def __init__(self, service):
        self.service = service
        self.pending = bytearray()
        self.selector = None
        self.updates = []
        self.closed = False
        self.interrupted = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, _seconds):
        pass

    def shutdown(self, _how):
        self.interrupted = True

    def recv_into(self, view):
        # Deliberately split both headers and values.
        count = min(3, len(view), len(self.pending))
        view[:count] = self.pending[:count]
        del self.pending[:count]
        return count

    def update(self, value):
        wid = int(self is self.service.bad_watcher and value != 1)
        self.pending += struct.pack("!HHIIIQ", 24, 173, 0, wid, 0, value)
        self.updates.append((self.service.phase, value))

    def sendall(self, data):
        with self.service.lock:
            while data:
                size, kind = struct.unpack_from("!HH", data)
                if kind == 168:
                    flags, value = struct.unpack_from("!IQ", data, 4)
                    if flags != 0:
                        raise AssertionError("expected an exact transient SET")
                    selector = bytes(data[16:size])
                    self.service.values[selector] = value
                    for peer in self.service.peers:
                        if peer.selector == selector and not peer.closed:
                            peer.update(value)
                elif kind == 169:
                    selector = bytes(data[4:size])
                    value = self.service.values[selector]
                    self.pending += struct.pack("!HHIQ", 16 + len(selector), 170, 0, value) + selector
                    self.pending += struct.pack("!HH", 4, 171)
                elif kind == 172:
                    if self.selector is not None:
                        raise AssertionError("reused a live WATCH subscription")
                    self.selector = bytes(data[4:size])
                    self.update(self.service.values[self.selector])
                else:
                    raise AssertionError(f"unexpected request type: {kind}")
                data = data[size:]


class Service:
    def __init__(self, *, corrupt_watcher=None):
        self.peers = []
        self.values = {}
        self.lock = Lock()
        self.phase = "prepare"
        self.corrupt_watcher = corrupt_watcher
        self.bad_watcher = None

    def connect(self, _endpoint, _deadline):
        peer = Peer(self)
        if len(self.peers) == self.corrupt_watcher:
            self.bad_watcher = peer
        self.peers.append(peer)
        return peer

    @contextmanager
    def measure(self):
        self.phase = "measure"
        yield


class WatchWorkloadTests(unittest.TestCase):
    def test_readiness_confirms_registration_and_changed_value(self):
        service = Service()
        peer = service.connect(None, None)
        watch.ready(peer, time.monotonic() + 2)
        self.assertEqual(peer.updates, [("prepare", 1), ("prepare", 2)])
        self.assertFalse(peer.pending)

    def test_independent_subscriptions_and_initial_replay_outside_measurement(self):
        service = Service()
        with patch.object(watch, "connect", service.connect):
            result = watch.exercise(Path("private.sock"), warmup=0, operations=3, concurrency=2,
                                    timeout=2, measurement=service.measure)
        self.assertEqual(result["verified_notifications"], 3 * watch.WATCHERS_PER_UPDATE)
        self.assertEqual(result["verified_notifications_per_second"],
                         result["operations_per_second"] * watch.WATCHERS_PER_UPDATE)
        width = 1 + watch.WATCHERS_PER_UPDATE
        self.assertEqual(len(service.peers), 2 * width)
        for index in range(2):
            setter, *watchers = service.peers[index * width:(index + 1) * width]
            self.assertIsNone(setter.selector)
            selector = f"gnunet-perf-compare\0watch-{index}\0".encode()
            for peer in watchers:
                self.assertEqual(peer.selector, selector)
                self.assertEqual(peer.updates, [("prepare", 1), ("measure", 2)] + (
                    [("measure", 3)] if index == 0 else []))
                self.assertFalse(peer.pending)
        self.assertTrue(all(peer.closed and not peer.interrupted for peer in service.peers))

    def test_a_bad_response_from_the_last_watcher_retires_the_group(self):
        service = Service(corrupt_watcher=watch.WATCHERS_PER_UPDATE)
        with patch.object(watch, "connect", service.connect):
            with self.assertRaisesRegex(ValueError, "subscription ID"):
                watch.exercise(Path("private.sock"), warmup=0, operations=1, concurrency=1, timeout=2)
        self.assertEqual(len(service.peers), 1 + watch.WATCHERS_PER_UPDATE)
        self.assertTrue(all(peer.closed and peer.interrupted for peer in service.peers))
