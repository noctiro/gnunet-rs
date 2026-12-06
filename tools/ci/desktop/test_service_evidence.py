"""Validate frozen service-manager logs without running native service recipes."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from service_evidence import MAX_LINE_BYTES, validate_service_log


PEER = b"01" * 32
READY = b"READY " + PEER + b" tcp=none udp=none"
STOPPED = b"STOPPED"


class ServiceEvidence(unittest.TestCase):
    def validate(self, contents):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "service.log"
            path.write_bytes(contents)
            return validate_service_log(path)

    def test_native_log_output_preserves_restart_identity(self):
        for ending in (b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                rows = (
                    b"Probing service lifecycle with an empty HELLO directory and DNS disabled",
                    READY, b"        STATE              : 1  STOPPED",
                    STOPPED, b"[SC] StartService SUCCESS\xfe", READY, STOPPED,
                    b"[SC] DeleteService SUCCESS", b"",
                )
                self.assertEqual(self.validate(ending.join(rows)),
                                 {"peer_identity": PEER.decode("ascii"), "completed_cycles": 2})

    def test_requires_valid_readiness_and_retirement_for_both_cycles(self):
        cases = [
            ([], "complete service lifecycle"),
            ([READY, STOPPED], "complete service lifecycle"),
            ([STOPPED, READY, STOPPED, READY], "valid service readiness"),
            ([READY, READY, STOPPED, STOPPED], "expected service retirement"),
            ([READY, b"STOPPED stray", READY, STOPPED], "expected service retirement"),
            ([READY, STOPPED, READY.replace(PEER, b"2" * 64), STOPPED], "changed peer identity"),
            ([READY.replace(PEER, b"0" * 64), STOPPED, READY, STOPPED], "valid service readiness"),
            ([READY.replace(b"tcp=none", b"tcp=127.0.0.1:80"), STOPPED, READY, STOPPED],
             "valid service readiness"),
            ([READY, STOPPED, READY, STOPPED, STOPPED], "unexpected service lifecycle"),
        ]
        for rows, reason in cases:
            with self.subTest(reason=reason, rows=rows), self.assertRaisesRegex(ValueError, reason):
                self.validate(b"\n".join([*rows, b""]))

    def test_refuses_truncated_record_or_unbounded_diagnostic_line(self):
        with self.assertRaisesRegex(ValueError, "unexpected service lifecycle"):
            self.validate(b"\n".join([READY, STOPPED, READY, STOPPED]))
        with self.assertRaisesRegex(ValueError, "size limit"):
            self.validate(b"x" * (MAX_LINE_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
