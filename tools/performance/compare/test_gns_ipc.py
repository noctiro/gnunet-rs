import base64
from pathlib import Path
import socket
import struct
import sys
import time
import unittest

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from daemon_compare.base32 import GNUNET_BASE32, RFC4648_BASE32
from gns_ipc import Session, edkey_wire
from gns_local import delegated_plan, labels
from ipc_workload import read_exact


_TEST_KEY = struct.pack("!I", 65556) + bytes(range(1, 33))
_TEST_DISPLAY = base64.b32encode(_TEST_KEY).rstrip(b"=").translate(
    bytes.maketrans(RFC4648_BASE32, GNUNET_BASE32)
) + b"\n"
_RESULT = struct.Struct("!HHII")
_RECORD = struct.Struct("!QHHI")


def response(rid, address, *, value=None, kind=None, pad=b"\0"):
    value = address.value.packed if value is None else value
    body = _RECORD.pack(1, len(value), 0, address.record_type if kind is None else kind)
    body += value + pad * (32 - _RECORD.size - len(value))
    return _RESULT.pack(_RESULT.size + len(body), 501, rid, 1) + body


class GnsIPCTests(unittest.TestCase):
    def test_exact_local_authority_and_two_requests_on_one_socket(self):
        a, aaaa, *_ = labels(4)
        self.assertEqual(edkey_wire(_TEST_DISPLAY), _TEST_KEY)
        left, right = socket.socketpair()
        with left, right:
            session = Session(_TEST_KEY, (a, aaaa))
            for index, address in enumerate((a, aaaa), 1):
                right.sendall(response(index, address))
                self.assertTrue(session.lookup(left, index - 1, time.monotonic() + 1))
                request = bytearray(21 + len(_TEST_KEY) + len(address.name))
                read_exact(right, memoryview(request), time.monotonic() + 1)
                size, kind, rid, local, depth, record_type, key_size = struct.unpack_from("!HHIHHII", request)
                self.assertEqual((size, kind, rid, local, depth, record_type, key_size),
                                 (len(request), 500, index, 1, 128, address.record_type, len(_TEST_KEY)))
                self.assertEqual(request[20:], _TEST_KEY + address.name + b"\0")

    def test_waiting_for_publication_can_distinguish_absence_from_wrong_result(self):
        a, _, different, _ = labels(4)
        valid_empty = _RESULT.pack(_RESULT.size, 501, 1, 0)
        cases = (response(2, a), response(1, a, value=different.value.packed),
                 response(1, a, kind=28), response(1, a, pad=b"x"))
        for frame in (valid_empty, *cases):
            with self.subTest(frame=frame):
                left, right = socket.socketpair()
                with left, right:
                    right.sendall(frame)
                    session = Session(_TEST_KEY, (a,))
                    if frame == valid_empty:
                        self.assertFalse(session.lookup(left, 0, time.monotonic() + 1))
                    else:
                        with self.assertRaises(ValueError):
                            session.lookup(left, 0, time.monotonic() + 1)

    def test_delegated_lookup_sends_both_labels_and_checks_missing_leaf(self):
        plan = delegated_plan()
        address = plan.cli_cases["PKEY"]
        left, right = socket.socketpair()
        with left, right:
            session = Session(_TEST_KEY, (address,))
            right.sendall(response(1, address))
            self.assertTrue(session.lookup(left, 0, time.monotonic() + 1))
            request = bytearray(21 + len(_TEST_KEY) + len(address.name))
            read_exact(right, memoryview(request), time.monotonic() + 1)
            self.assertEqual(request[20:], _TEST_KEY + b"leaf.delegate-pkey\0")

            missing = plan.missing[0]
            right.sendall(_RESULT.pack(_RESULT.size, 501, 2, 0))
            session.check_missing(left, missing, time.monotonic() + 1)
            request = bytearray(21 + len(_TEST_KEY) + len(missing))
            read_exact(right, memoryview(request), time.monotonic() + 1)
            self.assertEqual(request[20:], _TEST_KEY + b"absent.delegate-pkey\0")

            right.sendall(response(3, address))
            with self.assertRaisesRegex(ValueError, "absent GNS fixture name returned an address"):
                session.check_missing(left, missing, time.monotonic() + 1)


if __name__ == "__main__":
    unittest.main()
