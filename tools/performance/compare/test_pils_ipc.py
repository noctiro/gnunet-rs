from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha512
from pathlib import Path
import socket
import struct
import time
import unittest
from unittest.mock import patch

import run  # Set up the shared reference imports as the comparison entry point does.
import pils_ipc as ipc


def exact(peer, size):
    body = bytearray()
    while len(body) < size:
        data = peer.recv(size - len(body))
        if not data:
            raise EOFError("PILS fixture connection closed early")
        body.extend(data)
    return body


def reply(peer, kind, body):
    packet = struct.pack("!HH", len(body) + 4, kind) + body
    peer.sendall(packet[:3])
    peer.sendall(packet[3:])


class PilsIpcTests(unittest.TestCase):
    def serve(self, peer, count, defect=None):
        with peer:
            peer.settimeout(2)
            address_hash = sha512(b"").digest()
            if defect == "hash":
                address_hash = bytes(64)
            expires = time.time_ns() // 1000 + 10_000_000 if defect != "expired" else 1
            hello = struct.pack("!32s64sQ", ipc.IDENTITY, bytes(range(64)), expires)
            reply(peer, 1831, address_hash + struct.pack("!I", len(hello)) + hello)
            if defect in ("hash", "expired"):
                self.assertEqual(peer.recv(1), b"")
                return

            for index in range(count):
                size, kind = struct.unpack("!HH", exact(peer, 4))
                self.assertEqual((size, kind), (32, 1832))
                body = exact(peer, size - 4)
                self.assertEqual(struct.unpack_from("!III", body), (index + 1, 24, 0))
                self.assertEqual(body[12:], f"PILS benchmark {index % 2}".encode())
                signature = ipc._VECTORS[index % 2][1]
                signer = ipc.IDENTITY if defect != "signer" else bytes(32)
                request_id = index + 1 if defect != "request-id" else index
                if defect == "other-payload":
                    signature = ipc._VECTORS[1 - index % 2][1]
                if defect == "zero-signature":
                    signature = bytes(64)
                reply(peer, 1833 if defect != "response-type" else 1831,
                      struct.pack("!32s64sI", signer, signature, request_id))

    def test_persistent_workers_prepare_and_verify_alternating_payloads(self):
        with ThreadPoolExecutor(max_workers=2) as pool, ExitStack() as stack:
            clients, servers = [], []
            # One warmup and three or two measured requests per connection.
            for count in (4, 3):
                client, peer = socket.socketpair()
                clients.append(stack.enter_context(client))
                stack.enter_context(peer)
                servers.append(pool.submit(self.serve, peer, count))
            with patch.object(ipc, "connect", side_effect=clients):
                result = ipc.exercise(Path("pils.sock"), warmup=2, operations=5, concurrency=2, timeout=2)
            for server in servers:
                server.result()
        self.assertEqual((result["warmup_completed"], result["operations_completed"]), (2, 5))
        self.assertEqual(result["payload_bytes"], 16)

    def test_startup_requires_valid_announcement_and_signing_reply(self):
        cases = {"hash": "PEER_ID", "expired": "PEER_ID", "response-type": "SIGN_RESULT",
                 "signer": "SIGN_RESULT", "request-id": "SIGN_RESULT", "other-payload": "SIGN_RESULT",
                 "zero-signature": "SIGN_RESULT"}
        for defect, stage in cases.items():
            with self.subTest(defect=defect), ThreadPoolExecutor(max_workers=1) as pool:
                client, peer = socket.socketpair()
                with peer:
                    server = pool.submit(self.serve, peer, 1, defect)
                    with client, self.assertRaisesRegex(ValueError, stage):
                        ipc.ready(client, time.monotonic() + 2)
                    server.result()

    def test_cli_selects_official_identity_and_native_public_command(self):
        profile = run.PROFILES["pils"]
        self.assertEqual(profile.command.reference_role, "identity")
        self.assertEqual(profile.command.rust_target[1], "gnunet-pils")
        self.assertEqual(profile.command.arguments, ("-1",))
        self.assertEqual(profile.command.stdout, b"ZC1QJAM19MD0EA8B9HP3BKEAYSSJDNQYCGKH29FV0NX179ZYQF70\n")


if __name__ == "__main__":
    unittest.main()
