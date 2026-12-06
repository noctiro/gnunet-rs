from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import socket
import struct
import time
import unittest
from unittest.mock import patch

import core_ipc


IDENTITY = bytes(range(1, 33))
OTHER_PEER = bytes(reversed(IDENTITY))
ENDPOINT = Path("core.sock")


def frame(peer):
    def exact(size):
        result = bytearray()
        while len(result) < size:
            chunk = peer.recv(size - len(result))
            if not chunk:
                raise EOFError("closed CORE fixture session")
            result.extend(chunk)
        return result

    size, kind = struct.unpack("!HH", exact(4))
    if size < 4:
        raise ValueError("invalid CORE fixture frame size")
    return kind, exact(size - 4)


def reply(peer, kind, body):
    packet = struct.pack("!HH", len(body) + 4, kind) + body
    peer.sendall(packet[:3])
    peer.sendall(packet[3:])


class CoreIpcTests(unittest.TestCase):
    def serve(self, peer, sequences, payload_bytes, defect=None):
        with peer:
            peer.settimeout(3)
            kind, init = frame(peer)
            self.assertEqual(kind, 64)
            options, subscription = struct.unpack("!IH", init)
            self.assertEqual(options, 0)
            identity = OTHER_PEER if defect == "init-identity" else IDENTITY
            reply(peer, 65, struct.pack("!I32s", 0, identity) + struct.pack("=I", 2))
            if defect == "init-identity":
                self.assertEqual(peer.recv(1), b"")
                return subscription

            for sequence in sequences:
                kind, request = frame(peer)
                self.assertEqual(kind, 74)
                priority, deadline, target, reserved, size, request_id = struct.unpack("!IQ32sIHH", request)
                self.assertEqual((priority, deadline, target, reserved), (1, 0, IDENTITY, 0))
                self.assertEqual(size, 4 + payload_bytes)
                self.assertEqual(request_id, sequence & 65535)
                grant = 0 if defect == "reservation-size" else size
                grant_id = request_id + 1 if defect == "reservation-id" else request_id
                grant_peer = OTHER_PEER if defect == "reservation-peer" else IDENTITY
                reply(peer, 75, struct.pack("!HH32s", grant, grant_id, grant_peer))
                if defect and defect.startswith("reservation-"):
                    self.assertEqual(peer.recv(1), b"")
                    return subscription

                kind, packet = frame(peer)
                self.assertEqual(kind, 76)
                self.assertEqual(struct.unpack("!IQ32s", packet[:44]), (1, 0, IDENTITY))
                message = packet[44:]
                self.assertEqual(len(message), size)
                self.assertEqual(struct.unpack_from("!HHQ", message), (size, subscription, sequence))
                if defect == "inbound-payload":
                    message[-1] ^= 1
                sender = OTHER_PEER if defect == "inbound-peer" else IDENTITY
                reply(peer, 70, sender + message)
            return subscription

    def test_persistent_workers_use_distinct_types_and_verify_large_messages(self):
        payload_bytes = core_ipc.MAX_PAYLOAD_BYTES
        workload = core_ipc.SelfDelivery(IDENTITY, payload_bytes)
        with ThreadPoolExecutor(max_workers=3) as pool, ExitStack() as stack:
            clients, servers = [], []
            # One warmup per client, then 3, 2, and 2 measured exchanges.
            for count in (4, 3, 3):
                client, peer = socket.socketpair()
                clients.append(stack.enter_context(client))
                stack.enter_context(peer)
                servers.append(pool.submit(self.serve, peer, range(1, count + 1), payload_bytes))
            with patch.object(core_ipc, "connect", side_effect=clients):
                result = workload.exercise(ENDPOINT, warmup=3, operations=7, concurrency=3, timeout=3)
            self.assertEqual(len({server.result() for server in servers}), 3)
        self.assertEqual(result["warmup_completed"], 3)
        self.assertEqual(result["operations_completed"], 7)
        self.assertEqual(result["payload_bytes"], payload_bytes)
        self.assertEqual(result["verified_payload_bytes_per_second"], result["operations_per_second"] * payload_bytes)

    def test_readiness_requires_self_delivery_from_expected_identity(self):
        workload = core_ipc.SelfDelivery(IDENTITY, core_ipc.MIN_PAYLOAD_BYTES)
        with ThreadPoolExecutor(max_workers=1) as pool:
            client, peer = socket.socketpair()
            with client, peer:
                server = pool.submit(self.serve, peer, (1,), core_ipc.MIN_PAYLOAD_BYTES)
                workload.ready(client, time.monotonic() + 3)
                server.result()

    def test_bad_reply_aborts_workload_without_counting_a_delivery(self):
        workload = core_ipc.SelfDelivery(IDENTITY)
        for defect, stage in (("init-identity", "INIT_REPLY"), ("reservation-size", "SEND_READY"),
                              ("reservation-id", "SEND_READY"), ("reservation-peer", "SEND_READY"),
                              ("inbound-peer", "NOTIFY_INBOUND"), ("inbound-payload", "NOTIFY_INBOUND")):
            with self.subTest(defect=defect), ThreadPoolExecutor(max_workers=1) as pool:
                client, peer = socket.socketpair()
                with client, peer:
                    server = pool.submit(self.serve, peer, (1,), core_ipc.DEFAULT_PAYLOAD_BYTES, defect)
                    with patch.object(core_ipc, "connect", return_value=client):
                        with self.assertRaisesRegex(ValueError, stage):
                            workload.exercise(ENDPOINT, warmup=0, operations=1, concurrency=1, timeout=3)
                    server.result()


if __name__ == "__main__":
    unittest.main()
