"""Exercise private stream gating without running any daemons."""

import asyncio
from contextlib import ExitStack
from pathlib import Path
import socket
from struct import pack
from tempfile import TemporaryDirectory
from threading import Event
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, Mock, patch

from daemon_compare.frame_relay import Direction, RelayAction, UnixFrameRelay


def frame(kind, body):
    return pack("!HH", 4 + len(body), kind) + body


def read_exact(socket_, size):
    data = bytearray()
    while len(data) < size:
        chunk = socket_.recv(size - len(data))
        if not chunk:
            raise EOFError("private test socket ended early")
        data.extend(chunk)
    return bytes(data)


class FrameForwardingTests(IsolatedAsyncioTestCase):
    async def test_connection_observer_runs_with_the_original_sockets_before_forwarding(self):
        client, service = object(), object()
        events = []

        def writer(socket):
            return Mock(get_extra_info=lambda name: socket if name == "socket" else None,
                        wait_closed=AsyncMock())

        relay = UnixFrameRelay(None, "backend", lambda *_: None,
                               connected=lambda *binding: events.append(binding))
        client_writer, service_writer = writer(client), writer(service)

        async def forward(connection, direction, _reader, _writer):
            events.append((connection, direction))

        with (patch("daemon_compare.frame_relay.asyncio.open_unix_connection",
                    new=AsyncMock(return_value=(None, service_writer))),
              patch.object(relay, "_forward", new=forward)):
            await relay._bridge(3, None, client_writer)
        self.assertEqual(events[0], (3, client, service))
        self.assertCountEqual(events[1:], [(3, Direction.REQUEST), (3, Direction.REPLY)])

    async def test_disconnect_does_not_start_a_write(self):
        before, dropped, after = (frame(21, payload) for payload in (b"before", b"drop", b"after"))
        relay = UnixFrameRelay(None, None, lambda _, __, ___, raw: (
            RelayAction.DISCONNECT if raw == dropped else None))
        reader = asyncio.StreamReader()
        reader.feed_data(before + dropped + after)
        reader.feed_eof()
        written = Mock()

        class Writer:
            write = written

            async def drain(self):
                pass

        await relay._forward(1, Direction.REPLY, reader, Writer())
        written.assert_called_once_with(before)


class FrameRelayTests(TestCase):
    def test_disconnect_drops_an_exact_reply_and_retires_only_its_connection(self):
        request = frame(20, b"request")
        reply = frame(21, b"target reply")

        def observe(connection, direction, kind, message):
            if (connection, direction, kind, message) == (1, Direction.REPLY, 21, reply):
                return RelayAction.DISCONNECT
            return None

        with TemporaryDirectory(prefix="gn-frame-", dir="/tmp") as directory, ExitStack() as sockets:
            frontend, backend = (Path(directory) / name for name in ("front", "back"))
            listener = sockets.enter_context(socket.socket(socket.AF_UNIX))
            listener.bind(str(backend))
            listener.listen()
            listener.settimeout(3)

            def connect():
                client = sockets.enter_context(socket.socket(socket.AF_UNIX))
                client.settimeout(3)
                client.connect(str(frontend))
                service, _ = listener.accept()
                sockets.enter_context(service)
                service.settimeout(3)
                client.sendall(request)
                self.assertEqual(read_exact(service, len(request)), request)
                return client, service

            with UnixFrameRelay(frontend, backend, observe):
                original, original_service = connect()
                other, other_service = connect()
                original_service.sendall(reply)
                self.assertEqual(original.recv(1), b"")
                self.assertEqual(original_service.recv(1), b"")
                other_service.sendall(reply)
                self.assertEqual(read_exact(other, len(reply)), reply)
                recovered, recovered_service = connect()
                recovered_service.sendall(reply)
                self.assertEqual(read_exact(recovered, len(reply)), reply)
            self.assertFalse(frontend.exists())

    def test_holding_a_reply_preserves_frame_order_without_blocking_other_pipes(self):
        capture, release = Event(), Event()
        held_frame = frame(21, b"held")
        next_frame = frame(21, b"successor")
        request = frame(20, b"request")
        other_reply = frame(21, b"other")

        def observe(_connection, direction, kind, message):
            if direction is Direction.REPLY and kind == 21 and message == held_frame:
                capture.set()
                return release
            return None

        with TemporaryDirectory(prefix="gn-frame-", dir="/tmp") as directory:
            frontend, backend = (Path(directory) / name for name in ("front", "back"))
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(backend))
                listener.listen()
                listener.settimeout(3)
                with UnixFrameRelay(frontend, backend, observe), ExitStack() as sockets:
                    def connect():
                        client = sockets.enter_context(socket.socket(socket.AF_UNIX))
                        client.settimeout(3)
                        client.connect(str(frontend))
                        service, _ = listener.accept()
                        sockets.enter_context(service)
                        service.settimeout(3)
                        return client, service

                    client, service = connect()
                    service.sendall(held_frame[:2])
                    service.sendall(held_frame[2:] + next_frame)
                    self.assertTrue(capture.wait(3))
                    client.sendall(request)
                    self.assertEqual(read_exact(service, len(request)), request)

                    other_client, other_service = connect()
                    other_client.sendall(request)
                    self.assertEqual(read_exact(other_service, len(request)), request)
                    other_service.sendall(other_reply)
                    self.assertEqual(read_exact(other_client, len(other_reply)), other_reply)

                    with self.assertRaises(BlockingIOError):
                        client.setblocking(False)
                        try:
                            client.recv(1)
                        finally:
                            client.settimeout(3)
                    release.set()
                    expected = held_frame + next_frame
                    self.assertEqual(read_exact(client, len(expected)), expected)
            self.assertFalse(frontend.exists())

    def test_truncated_frame_is_reported_without_its_payload(self):
        with TemporaryDirectory(prefix="gn-frame-", dir="/tmp") as directory:
            frontend, backend = (Path(directory) / name for name in ("front", "back"))
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(backend))
                listener.listen()
                with self.assertRaisesRegex(RuntimeError, "peer closed inside a frame"):
                    with UnixFrameRelay(frontend, backend, lambda *_: None):
                        with socket.socket(socket.AF_UNIX) as client:
                            client.settimeout(3)
                            client.connect(str(frontend))
                            client.sendall(frame(20, b"partial")[:-1])
                            client.shutdown(socket.SHUT_WR)
                            self.assertEqual(client.recv(1), b"")
            self.assertFalse(frontend.exists())
