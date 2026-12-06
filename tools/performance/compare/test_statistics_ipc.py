import contextlib
import errno
from pathlib import Path
import struct
import threading
import time
import unittest
from unittest.mock import Mock, patch

import ipc_workload as workload
import statistics_ipc as ipc


class FixturePeer:
    """A synthetic peer using independent wire literals and fragmented reads."""

    def __init__(self, phase=lambda: None, alter=lambda response: response):
        self.phase = phase
        self.alter = alter
        self.requests = []
        self.pending = b""
        self.closed = False
        self.shutdown_called = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, seconds):
        if seconds <= 0:
            raise AssertionError("nonpositive socket timeout")

    def sendall(self, request):
        set_size, set_type, set_flags, value = struct.unpack_from("!HHIQ", request)
        get_size, get_type = struct.unpack_from("!HH", request, set_size)
        names = bytes(request[16:set_size])
        if (self.pending or set_type != 168 or set_flags != 0 or get_type != 169
                or get_size != 4 + len(names) or names != request[set_size + 4:]):
            raise AssertionError("unexpected outbound STATISTICS frames")
        subsystem, counter, terminator = names.split(b"\0")
        if terminator:
            raise AssertionError("expected an exact terminating NUL in GET and SET")
        self.requests.append((self.phase(), subsystem.decode(), counter.decode(), value))
        response = struct.pack("!HHIQ", 16 + len(names), 170, 42, value) + names
        self.pending = self.alter(response + b"\0\4\0\xab")

    def recv_into(self, view):
        chunk = self.pending[:min(3, len(view))]
        view[:len(chunk)] = chunk
        self.pending = self.pending[len(chunk):]
        return len(chunk)

    def shutdown(self, how):
        self.shutdown_called = True


class StatisticsIpcTest(unittest.TestCase):
    def test_churn_closes_each_connection_and_keeps_counter_names_bounded(self):
        peers = [FixturePeer() for _ in range(9)]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.exercise(Path("private.sock"), warmup=2, operations=7, concurrency=2, timeout=2,
                                  fresh_connections=True, sequence_offset=100)
        self.assertEqual((report["warmup_completed"], report["operations_completed"]), (2, 7))
        self.assertEqual(connect.call_count, 9)
        seen = {}
        for peer in peers:
            self.assertTrue(peer.closed)
            [(_, subsystem, counter, value)] = peer.requests
            self.assertEqual(subsystem, ipc.SUBSYSTEM)
            seen.setdefault(counter, []).append(value)
        self.assertEqual({counter: sorted(values) for counter, values in seen.items()},
                         {"counter-0": list(range(101, 106)), "counter-1": list(range(101, 105))})

    def test_roundtrip_checks_split_frames_and_uses_the_cli_selector(self):
        peer = FixturePeer()
        value = (1 << 64) - 1
        ipc.roundtrip(peer, value, time.monotonic() + 2)
        self.assertEqual(peer.requests, [(None, ipc.SUBSYSTEM, ipc.COUNTER, value)])
        self.assertFalse(peer.pending)

    def test_roundtrip_rejects_missing_or_malformed_value_and_end_without_replay(self):
        cases = (
            (lambda response: response[-4:], ValueError, "VALUE frame"),
            (lambda response: response[:4] + b"\x80" + response[5:], ValueError, "flags"),
            (lambda response: response[:15] + b"\x00" + response[16:], ValueError, "value"),
            (lambda response: response[:16] + b"x" + response[17:], ValueError, "names"),
            (lambda response: response[:-3] + b"\5\0\xab", ValueError, "header-only END"),
            (lambda response: response[:-4], ConnectionError, "closed during response"),
        )
        for alter, kind, detail in cases:
            with self.subTest(detail=detail):
                peer = FixturePeer(alter=alter)
                with self.assertRaisesRegex(kind, detail):
                    ipc.roundtrip(peer, 3, time.monotonic() + 2)
                self.assertEqual(len(peer.requests), 1)

    def test_roundtrip_does_not_send_after_deadline(self):
        peer = FixturePeer()
        with self.assertRaises(TimeoutError):
            ipc.roundtrip(peer, 3, time.monotonic() - 1)
        self.assertFalse(peer.requests)

    def test_connect_retries_only_absence_and_refusal(self):
        endpoint = Path("private.sock")
        given = [Mock() for _ in range(3)]
        given[0].connect.side_effect = OSError(errno.ENOENT, "absent")
        given[1].connect.side_effect = OSError(errno.ECONNREFUSED, "not listening")
        with patch.object(workload.socket, "socket", side_effect=given), patch.object(workload.time, "sleep"):
            self.assertIs(ipc.connect(endpoint, time.monotonic() + 2), given[2])
        for peer in given:
            peer.connect.assert_called_once_with(str(endpoint))
        for peer in given[:2]:
            peer.close.assert_called_once()
        given[2].close.assert_not_called()

        denied = Mock()
        denied.connect.side_effect = PermissionError(errno.EACCES, "denied")
        with patch.object(workload.socket, "socket", return_value=denied) as factory:
            with self.assertRaises(PermissionError):
                ipc.connect(endpoint, time.monotonic() + 2)
        factory.assert_called_once()
        denied.close.assert_called_once()

    def test_connect_stops_retrying_if_the_starting_process_exits(self):
        absent = Mock()
        absent.connect.side_effect = OSError(errno.ENOENT, "absent")
        check = Mock(side_effect=RuntimeError("daemon exited"))
        with patch.object(workload.socket, "socket", return_value=absent) as factory:
            with self.assertRaisesRegex(RuntimeError, "daemon exited"):
                workload.connect(Path("private.sock"), time.monotonic() + 2, before_retry=check)
        factory.assert_called_once()
        absent.close.assert_called_once()

    def test_exercise_keeps_one_connection_per_worker_across_warmup_and_measurement(self):
        phases = ["warmup"]
        coordinator = threading.current_thread()
        peers = [FixturePeer(phase=lambda: phases[-1]) for _ in range(3)]

        @contextlib.contextmanager
        def measurement():
            self.assertIs(threading.current_thread(), coordinator)
            phases.append("measured")
            yield
            phases.append("done")

        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = ipc.exercise(Path("private.sock"), warmup=4, operations=10,
                                  concurrency=3, timeout=2, measurement=measurement)
        self.assertEqual(connect.call_count, 3)
        self.assertEqual((report["warmup_completed"], report["operations_completed"],
                          report["concurrency"]), (4, 10, 3))
        self.assertEqual(phases, ["warmup", "measured", "done"])
        self.assertGreater(report["operations_per_second"], 0)
        self.assertLessEqual(report["p50_ns"], report["p95_ns"])
        self.assertLessEqual(report["p95_ns"], report["p99_ns"])
        for index, peer in enumerate(peers):
            expected_phases = ["warmup"] * (2 if index == 0 else 1) + ["measured"] * (4 if index == 0 else 3)
            self.assertEqual(peer.requests, [
                (phase, ipc.SUBSYSTEM, f"{ipc.COUNTER}-{index}", value)
                for value, phase in enumerate(expected_phases, 1)
            ])
            self.assertTrue(peer.closed)
            self.assertFalse(peer.shutdown_called)

    def test_failed_measurement_unwinds_and_closes_all_connections(self):
        broken = FixturePeer(alter=lambda response: response[-4:])
        peers = [broken, FixturePeer()]
        phase = []

        @contextlib.contextmanager
        def measurement():
            phase.append("entered")
            try:
                yield
            finally:
                phase.append("exited")

        with patch.object(ipc, "connect", side_effect=peers):
            with self.assertRaisesRegex(ValueError, "VALUE frame"):
                ipc.exercise(Path("private.sock"), warmup=0, operations=4,
                             concurrency=2, timeout=2, measurement=measurement)
        self.assertEqual(phase, ["entered", "exited"])
        self.assertEqual(len(broken.requests), 1)
        for peer in peers:
            self.assertTrue(peer.closed and peer.shutdown_called)

    def test_driver_cpu_uses_only_measured_exchange_threads(self):
        coordinator = threading.current_thread()
        clocks = threading.local()

        def worker_clock():
            self.assertIsNot(threading.current_thread(), coordinator)
            clocks.sample = getattr(clocks, "sample", 0) + 11
            self.assertLessEqual(clocks.sample, 22)
            return clocks.sample

        with (patch.object(ipc, "connect", side_effect=[FixturePeer() for _ in range(3)]),
              patch.object(workload.time, "thread_time_ns", side_effect=worker_clock) as clock,
              patch.object(workload.time, "process_time_ns", side_effect=AssertionError("includes observers"))):
            report = ipc.exercise(Path("private.sock"), warmup=4, operations=10, concurrency=3, timeout=2)
        self.assertEqual(report["driver_cpu_ns"], 33)
        self.assertEqual(clock.call_count, 6)


if __name__ == "__main__":
    unittest.main()
