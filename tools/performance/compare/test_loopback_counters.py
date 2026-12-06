"""Check Linux network phase accounting with procfs fixtures."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import loopback_counters as counters


DEV = """\
Inter-|   Receive                                                |  Transmit
 face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed
    lo: 100 12 0 0 0 0 0 0 300 4 0 0 0 0 0 0
  eth0: 10000 128 0 0 0 0 0 0 3200 64 0 0 0 0 0 0
"""


class LoopbackCountersTest(unittest.TestCase):
    def test_uses_tx_only_and_selects_retransmit_field_by_name(self):
        with TemporaryDirectory() as directory, patch.object(counters, "PROC_NET", Path(directory)):
            (Path(directory) / "dev").write_text(DEV, encoding="ascii")
            (Path(directory) / "snmp").write_text(
                "Tcp: MaxConn RetransSegs InSegs\nTcp: -1 12 3\nUdp: InDatagrams\nUdp: 7\n", encoding="ascii",
            )
            self.assertEqual(counters.snapshot(), counters.Snapshot(300, 4, 12))

    def test_unavailable_retransmit_counter_does_not_replace_tx_or_zero_fill(self):
        with TemporaryDirectory() as directory, patch.object(counters, "PROC_NET", Path(directory)):
            (Path(directory) / "dev").write_text(DEV, encoding="ascii")
            first = counters.snapshot()
            (Path(directory) / "snmp").write_text("Tcp: InSegs\nTcp: 3\n", encoding="ascii")
            second = counters.snapshot()
        self.assertEqual(first, counters.Snapshot(300, 4, None))
        self.assertEqual(counters.deltas(first, second), {
            "loopback_tx_bytes": 0, "loopback_tx_packets": 0, "tcp_retransmitted_segments": None,
        })

    def test_malformed_or_reset_counters_cannot_produce_phase_deltas(self):
        with TemporaryDirectory() as directory, patch.object(counters, "PROC_NET", Path(directory)):
            (Path(directory) / "dev").write_text(DEV.replace("300 4", "300"), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "incomplete Linux loopback counters"):
                counters.snapshot()
        with self.assertRaisesRegex(ValueError, "loopback_tx_bytes"):
            counters.deltas(counters.Snapshot(300, 4, 1), counters.Snapshot(5, 4, 1))

    def test_overhead_uses_verified_work_and_preserves_anomalous_tx_observation(self):
        first, second = counters.Snapshot(100, 3, 5), counters.Snapshot(900, 8, 5)
        self.assertEqual(counters.deltas(first, second, verified_payload_bytes=400), {
            "loopback_tx_bytes": 800, "loopback_tx_packets": 5, "tcp_retransmitted_segments": 0,
            "overhead_bytes_per_payload_byte": 1,
        })
        self.assertIsNone(counters.deltas(first, second, verified_payload_bytes=1_000)[
            "overhead_bytes_per_payload_byte"])
