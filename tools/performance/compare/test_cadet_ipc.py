from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import socket
import struct
import time
import unittest
from unittest.mock import patch

import cadet_ipc as ipc


IDENTITY = bytes(range(1, 33))
ENDPOINT = Path("cadet.sock")
OUTGOING, INCOMING = 0x8000_0000, 57


def _read(peer, size):
    body = bytearray()
    while len(body) < size:
        data = peer.recv(size - len(body))
        if not data:
            raise EOFError("CADET fixture connection closed early")
        body.extend(data)
    return body


def _frame(peer):
    size, kind = struct.unpack("!HH", _read(peer, 4))
    if size < 4:
        raise ValueError("CADET fixture request has invalid frame length")
    return kind, _read(peer, size - 4)


def _send(peer, kind, body):
    packet = struct.pack("!HH", len(body) + 4, kind) + body
    peer.sendall(packet[:3])
    peer.sendall(packet[3:])


def _channel(channel):
    return struct.pack("!I", channel)


class LocalChannelsTests(unittest.TestCase):
    def serve(self, source, listener, count, payload_bytes, defect=None):
        with source, listener:
            for peer in (source, listener):
                peer.settimeout(2)
            kind, port = _frame(listener)
            self.assertEqual(kind, 1022)
            self.assertEqual(len(port), 64)
            self.assertEqual(_frame(source), (1024, struct.pack("!I32s64sI", OUTGOING, IDENTITY, port, 0)))
            if defect == "accept":
                _send(listener, 1024, struct.pack("!I32s64sI", OUTGOING, IDENTITY, port, 0))
                return
            _send(source, 1021, _channel(OUTGOING if defect != "credit" else INCOMING))
            if defect == "credit":
                self.assertEqual(source.recv(1), b"")
                return
            _send(listener, 1024, struct.pack("!I32s64sI", INCOMING, IDENTITY, port, 0))
            _send(listener, 1021, _channel(INCOMING))

            tail = bytes(index % 256 for index in range(payload_bytes - 8))
            for sequence in range(1, count + 1):
                for sender, receiver, src, dest, application_type in (
                        (source, listener, OUTGOING, INCOMING, 60_016),
                        (listener, source, INCOMING, OUTGOING, 60_017)):
                    kind, data = _frame(sender)
                    self.assertEqual(kind, 1020)
                    self.assertEqual(struct.unpack_from("!IIHHQ", data), (src, 0, 4 + payload_bytes,
                                                                          application_type, sequence))
                    self.assertEqual(data[20:], tail)
                    if defect == "payload":
                        data[-1] ^= 1
                    _send(receiver, 1020, struct.pack("!II", dest, 0) + data[8:])
                    if defect == "payload":
                        self.assertEqual(receiver.recv(1), b"")
                        return
                    self.assertEqual(_frame(receiver), (1021, _channel(dest)))
                    _send(sender, 1021, _channel(src))

            self.assertEqual(_frame(source), (1025, _channel(OUTGOING)))
            _send(listener, 1025, _channel(INCOMING if defect != "retirement" else INCOMING + 1))
            if defect != "retirement":
                self.assertEqual(_frame(listener), (1023, port))
            return bytes(port)

    def test_two_independent_pairs_exchange_large_messages_and_retire(self):
        payload_bytes = 32 * 1024
        workload = ipc.LocalChannels(IDENTITY, payload_bytes)
        with ThreadPoolExecutor(max_workers=2) as pool, ExitStack() as stack:
            clients, servers = [], []
            for count in (4, 3):  # One warmup followed by the split of five measured exchanges.
                for_client, for_server = map(list, zip(*(socket.socketpair() for _ in range(2)), strict=True))
                clients.extend(stack.enter_context(peer) for peer in for_client)
                for peer in for_server:
                    stack.enter_context(peer)
                servers.append(pool.submit(self.serve, *for_server, count, payload_bytes))
            prepared = []
            prepare = ipc._Pair.prepare

            def admit(pair, peers, deadline):
                prepare(pair, peers, deadline)
                prepared.append(pair)

            def connect(path, deadline):
                self.assertEqual(len(prepared), (4 - len(clients)) // 2)
                return clients.pop(0)

            with patch.object(ipc, "connect", connect), patch.object(ipc._Pair, "prepare", admit):
                result = workload.exercise(ENDPOINT, warmup=2, operations=5, concurrency=2, timeout=3)
            self.assertEqual(len({server.result() for server in servers}), 2)
        self.assertEqual(result["operations_completed"], 5)
        self.assertEqual(result["verified_payload_bytes_per_second"],
                         result["operations_per_second"] * 2 * payload_bytes)

    def test_startup_distinguishes_a_rejected_connection_from_a_verified_exchange(self):
        workload = ipc.LocalChannels(IDENTITY)
        first, closed = socket.socketpair()
        closed.close()
        with first, self.assertRaises(ipc.ReadinessPending):
            workload.ready(first, time.monotonic() + 2)
        with ThreadPoolExecutor(max_workers=1) as pool:
            replacement, server = socket.socketpair()
            with replacement, server:
                fixture = pool.submit(self.serve, server, server, 1, ipc.DEFAULT_PAYLOAD_BYTES)
                workload.ready(replacement, time.monotonic() + 2)
                fixture.result()

    def test_refuses_incorrect_channel_credit_delivery_and_retirement(self):
        for defect, error in (("accept", "incoming channel"), ("credit", "credit for a different channel"),
                              ("payload", "application message"), ("retirement", "retire the original")):
            with self.subTest(defect=defect), ThreadPoolExecutor(max_workers=1) as pool:
                client, server = socket.socketpair()
                with server:
                    fixture = pool.submit(self.serve, server, server, 1, ipc.DEFAULT_PAYLOAD_BYTES, defect)
                    with client, self.assertRaisesRegex(ValueError, error):
                        ipc.LocalChannels(IDENTITY).ready(client, time.monotonic() + 2)
                    fixture.result()


if __name__ == "__main__":
    unittest.main()
