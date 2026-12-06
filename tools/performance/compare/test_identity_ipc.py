"""Reject completed-looking workloads with stale lookups or retained egos."""

from struct import pack, unpack_from
import time
import unittest

import identity_ipc as ipc


class Peer:
    def __init__(self, *, stale=False, retain=False):
        self.pending = b""
        self.key = None
        self.name = None
        self.stale = stale
        self.retain = retain
        self.requests = []

    def settimeout(self, seconds):
        if seconds <= 0:
            raise AssertionError("nonpositive socket timeout")

    def update(self, name, key):
        return pack("!6H", 12 + len(name) + len(key), 626, len(name), 0, len(key), 0) + name + key

    def sendall(self, request):
        size, kind = unpack_from("!HH", request)
        if size != len(request) or self.pending:
            raise AssertionError("malformed request or overlapping exchanges")
        self.requests.append(kind)
        status = 0
        if kind == 624:
            self.pending = (self.update(self.name, self.key) if self.key else b"") + pack("!6H", 12, 626, 0, 1, 0, 0)
            return
        if kind == 629:
            name_len, key_len, tag = unpack_from("!HHI", request, 4)
            if (key_len, tag, size) != (36, 65556, 8 + key_len + name_len):
                raise AssertionError("invalid CREATE payload")
            self.name = bytes(request[-name_len:])
            self.key = bytes(request[8:44])
        elif kind == 631:
            name_len, reserved = unpack_from("!HH", request, 4)
            if (name_len, reserved, request[8:]) != (len(self.name), 0, self.name):
                raise AssertionError("invalid DELETE payload")
            if not self.retain:
                self.key = None
        elif kind == 632:
            if request[4:] != self.name:
                raise AssertionError("LOOKUP did not address the created ego")
            if self.key:
                key = self.key[:-1] + bytes((self.key[-1] ^ 1,)) if self.stale else self.key
                self.pending = self.update(self.name, key)
                return
            status = 200
        else:
            raise AssertionError(f"unexpected message: {kind}")
        self.pending = pack("!HHI", 8, 625, status)

    def recv_into(self, view):
        chunk = self.pending[:min(7, len(view))]
        view[:len(chunk)] = chunk
        self.pending = self.pending[len(chunk):]
        return len(chunk)


class IdentityWorkload(unittest.TestCase):
    def test_checked_cycle_and_empty_inventory(self):
        peer = Peer()
        deadline = time.monotonic() + 2
        ipc.ready(peer, deadline)
        ipc.verify_empty(peer, deadline)
        self.assertEqual(peer.requests, [629, 632, 631, 632, 624])
        self.assertEqual(peer.pending, b"")

    def test_stale_key_or_remaining_ego_fails(self):
        deadline = time.monotonic() + 2
        with self.assertRaisesRegex(ValueError, "wrong name or key"):
            ipc.ready(Peer(stale=True), deadline)
        peer = Peer(retain=True)
        with self.assertRaisesRegex(ValueError, "LOOKUP after DELETE"):
            ipc.ready(peer, deadline)
        inventory = Peer()
        inventory.key, inventory.name = peer.key, peer.name
        with self.assertRaisesRegex(ValueError, "did not end empty"):
            ipc.verify_empty(inventory, deadline)


if __name__ == "__main__":
    unittest.main()
