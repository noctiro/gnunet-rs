#!/usr/bin/env python3
"""Check desktop Resolver evidence without building or starting GNUnet."""

import io
import json
import runpy
import socket
import tempfile
import unittest
from pathlib import Path


TOOLS = runpy.run_path(str(Path(__file__).with_name("desktop-package.py")))
WIRE_ID = b"\x00\xff\x80\x01"
END = b"\x00\x08\x00\x05" + WIRE_ID


class Stream:
    def __init__(self, replies):
        self.replies = io.BytesIO(replies)
        self.request = None

    def settimeout(self, seconds):
        if seconds <= 0:
            raise ValueError("expected positive timeout")

    def sendall(self, data):
        self.request = data

    def recv(self, length):
        return self.replies.read(min(length, 3))


class DesktopResolver(unittest.TestCase):
    def test_address_and_end_with_split_reads(self):
        stream = Stream(b"\x00\x0c\x00\x05" + WIRE_ID + b"\x7f\x00\x00\x01" + END)
        result = TOOLS["resolver_query"](stream, WIRE_ID, socket.AF_INET, b"localhost\0")
        self.assertEqual(result, {"127.0.0.1"})
        self.assertEqual(stream.request[:8], b"\x00\x1a\x00\x04\x00\x00\x00\x00")
        self.assertEqual(stream.request[12:], WIRE_ID + b"localhost\0")

    def test_reverse_name_and_no_record_are_distinct(self):
        frame = b"\x00\x13\x00\x05" + WIRE_ID + b"Localhost.\0"
        for replies, expected in ((frame + END, {"localhost"}), (END, set())):
            with self.subTest(expected=expected):
                result = TOOLS["resolver_query"](Stream(replies), WIRE_ID, socket.AF_INET, b"\x7f\0\0\x01",
                                                 reverse=True)
                self.assertEqual(result, expected)

    def test_wrong_id_short_frame_and_absent_end_fail(self):
        frame = b"\x00\x0c\x00\x05" + WIRE_ID + b"\x7f\0\0\x01"
        for replies in (END[:7] + b"\xff", frame[:9], frame):
            with self.subTest(replies=replies), self.assertRaises(RuntimeError):
                TOOLS["resolver_query"](Stream(replies), WIRE_ID, socket.AF_INET, b"localhost\0")

    def test_numeric_ptr_is_never_positive(self):
        frame = b"\x00\x12\x00\x05" + WIRE_ID + b"127.0.0.1\0"
        with self.assertRaisesRegex(RuntimeError, "numeric RESOLVER PTR"):
            TOOLS["resolver_query"](Stream(frame + END), WIRE_ID, socket.AF_INET, b"\x7f\0\0\x01", reverse=True)


class DesktopReceipt(unittest.TestCase):
    def test_candidate_refuses_resolver_log_tampering(self):
        revision = "1" * 40
        target = "x86_64-unknown-linux-gnu"
        profile = {"name": target, "target": target, "system": "Linux", "machine": "x86_64"}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / "archive.tar.gz"
            archive.write_bytes(b"test archive bytes")
            identity = TOOLS["archive_identity"](archive)
            resolver = directory / TOOLS["RESOLVER_LOG"]
            resolver.write_text('{"record":"A","status":"matched"}\n', encoding="utf-8")
            base = {"schema": TOOLS["EVIDENCE_SCHEMA"], "status": "passed", "target": target,
                    "source_revision": revision}
            package = directory / "package.json"
            package.write_text(json.dumps({**base, "kind": TOOLS["PACKAGE_PROBE"], "archive": identity,
                                            "host": {"system": "Linux", "machine": "x86_64", "release": "6.8"},
                                            "resolver_sha256": TOOLS["archive_identity"](resolver)["sha256"]}),
                               encoding="utf-8")
            (directory / "service.json").write_text(json.dumps({**base, "kind": TOOLS["SERVICE_PROBE"],
                                                            "exit_code": 0, "archive_before": identity,
                                                            "archive_after": identity,
                                                            "package_receipt_sha256":
                                                                TOOLS["archive_identity"](package)["sha256"]}),
                                                   encoding="utf-8")
            self.assertEqual(TOOLS["check_profile"](archive, directory, revision, profile)["archive"], identity)
            resolver.write_text("replacement", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "RESOLVER evidence"):
                TOOLS["check_profile"](archive, directory, revision, profile)


if __name__ == "__main__":
    unittest.main()
