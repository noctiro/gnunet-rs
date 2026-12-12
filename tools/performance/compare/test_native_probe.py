"""Controls for the native driver's measurement and transcript boundary."""
from io import BytesIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

import native_probe


class TrafficOutput(unittest.TestCase):
    line = (b"DONE operations=400 elapsed_ns=1000000000 p50_ns=100 p95_ns=200 "
            b"p99_ns=300 payload_bytes=1024 window=16 driver_cpu_ns=200000000\n")

    def test_accepts_verified_work_and_excludes_acknowledgements_from_goodput(self):
        result = native_probe.result(self.line, operations=400, window=16, payload_bytes=1024)
        self.assertEqual(result["verified_payload_bytes_per_second"], 409600)
        self.assertEqual(result["driver_cpu_ns"], 200000000)

    def test_incomplete_work_or_inconsistent_latency_cannot_produce_goodput(self):
        for old, new in ((b"operations=400", b"operations=399"), (b"window=16", b"window=1"),
                         (b"elapsed_ns=1000000000", b"elapsed_ns=0"), (b"p95_ns=200", b"p95_ns=301"),
                         (b"payload_bytes=1024", b"payload_bytes=1"), (b"\n", b"")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                native_probe.result(self.line.replace(old, new), operations=400, window=16, payload_bytes=1024)

    def paced(self, line):
        return native_probe.result(line, operations=100, window=16, payload_bytes=1024,
                                   pace=native_probe.PacedLoad(50, 100, 2000))

    paced_line = (b"PACED operations=80 elapsed_ns=2100000000 p50_ns=100 p95_ns=200000000 "
                  b"p99_ns=300000000 payload_bytes=1024 window=16 driver_cpu_ns=200000000 "
                  b"offered_operations=100 offer_window_ns=2000000000 backpressured_operations=17 "
                  b"scheduler_missed_operations=3 late_operations=12\n")

    def test_paced_counts_split_backpressure_scheduler_and_ack_deadlines(self):
        row = self.paced(self.paced_line)
        self.assertEqual(row["on_time_operations"], 68)
        self.assertEqual(row["on_time_operations_per_second"], 34)
        self.assertEqual(row["on_time_operations_percent"], 68)
        self.assertEqual(row["backpressured_operations_percent"], 17)
        self.assertEqual(row["scheduler_missed_operations_percent"], 3)
        self.assertAlmostEqual(row["verified_payload_bytes_per_second"], 81920 / 2.1)
        self.assertEqual(native_probe.PacedLoad(3, 100, 2000).offer_window_ns(1), 333333334)

    def test_paced_zero_work_has_zero_goodput_and_no_latency(self):
        row = self.paced(self.paced_line.replace(b"operations=80", b"operations=0")
                         .replace(b"p50_ns=100 p95_ns=200000000 p99_ns=300000000", b"p50_ns=0 p95_ns=0 p99_ns=0")
                         .replace(b"backpressured_operations=17", b"backpressured_operations=0")
                         .replace(b"scheduler_missed_operations=3 late_operations=12",
                                  b"scheduler_missed_operations=100 late_operations=0"))
        self.assertEqual(row["verified_payload_bytes_per_second"], 0)
        self.assertEqual(row["on_time_operations_per_second"], 0)
        self.assertEqual(row["scheduler_missed_operations_percent"], 100)
        self.assertIsNone(row["p95_ns"])

    def test_invalid_paced_window_and_outcome_accounting_cannot_qualify(self):
        for old, new in ((b"operations=80", b"operations=81"),
                         (b"offer_window_ns=2000000000", b"offer_window_ns=2000000001"),
                         (b"elapsed_ns=2100000000", b"elapsed_ns=1999999999"),
                         (b"elapsed_ns=2100000000", b"elapsed_ns=4000000000"),
                         (b"late_operations=12", b"late_operations=0"),
                         (b"late_operations=12", b"late_operations=81")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                self.paced(self.paced_line.replace(old, new))

    def test_receiver_failure_interrupts_a_pending_sender_read(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sender.stdout"
            path.touch()
            sender = {"row": {"name": "sender"}, "out_path": path, "process": Mock(poll=Mock(return_value=None))}
            receiver = {"row": {"name": "receiver"}, "process": Mock(poll=Mock(return_value=1))}
            reader = native_probe.Transcript(sender, companion=receiver)
            with self.assertRaisesRegex(ValueError, "receiver exited while waiting for sender"):
                reader.read(time.monotonic() + 1, size=64)

    def test_preserves_partial_record_until_newline_and_refuses_oversized_record(self):
        reader = native_probe.Transcript({"row": {"name": "probe"}})
        transcript = BytesIO(b"READY peer\nCONNECT")
        self.assertEqual(reader._read(transcript, 20), b"READY peer\n")
        self.assertIsNone(reader._read(transcript, 20))
        transcript.write(b"ED peer\n" + b"x" * 40)
        self.assertEqual(reader._read(transcript, 20), b"CONNECTED peer\n")
        with self.assertRaisesRegex(ValueError, "oversized"):
            reader._read(transcript, 20)
