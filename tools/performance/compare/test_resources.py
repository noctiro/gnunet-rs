"""Exercise phase counters and ownership without launching a daemon."""

import ctypes
from dataclasses import replace
from subprocess import Popen
import sys
from threading import Event, current_thread
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import native_resources
from group_resources import GroupSampler
from native_resources import COUNTER_FIELDS, Reason, Sample, SamplingRefused


OWNED = object()
ACTORS = {"service": OWNED}


def observation(at, **fields):
    return replace(Sample(
        pid=42, platform="darwin", source="test-source",
        observed_monotonic_ns=at,
        cpu_user_ns=0, cpu_system_ns=0, rss_current_bytes=1024,
        rss_peak_bytes=None, physical_footprint_current_bytes=None,
        process_start_marker=37, process_start_marker_unit="test-ticks",
        process_exited_observed=False, reasons=(),
    ), **fields)


class SamplerTests(unittest.TestCase):
    def test_idle_and_load_have_separate_metrics_and_endpoint_cpu(self):
        controller = current_thread()
        sampled = Event()
        start_idle = observation(10, cpu_user_ns=1_000_000, cpu_system_ns=2_000_000)
        idle_load = observation(20, rss_current_bytes=8192,
                                cpu_user_ns=2_000_000, cpu_system_ns=3_000_000)
        end_idle = observation(30, rss_current_bytes=4096, rss_peak_bytes=16_384,
                               physical_footprint_current_bytes=3072,
                               cpu_user_ns=3_000_000, cpu_system_ns=5_000_000)
        start_load = observation(50, cpu_user_ns=4_000_000, cpu_system_ns=6_000_000)
        end_load = observation(70, rss_current_bytes=2048, cpu_user_ns=4_000_000, cpu_system_ns=6_000_000)
        endpoints = iter((start_idle, end_idle, start_load, end_load))
        periodic = idle_load

        def read(process, *, storage_io):
            self.assertIs(process, OWNED)
            if current_thread() is controller:
                self.assertTrue(storage_io)
                return next(endpoints)
            self.assertFalse(storage_io)
            sampled.set()
            return periodic

        with patch("resources.sample", side_effect=read), GroupSampler(ACTORS, .01) as sampler:
            sampler.begin("idle")
            self.assertTrue(sampled.wait(1))
            idle = sampler.end()["actors"]["service"]
            periodic = observation(65, cpu_user_ns=4_000_000, cpu_system_ns=6_000_000)
            sampler.begin("load")
            load = sampler.end()["actors"]["service"]

        self.assertEqual(idle["phase"], "idle")
        self.assertEqual(idle["process_identity"], (42, "darwin", "test-source", 37, "test-ticks"))
        self.assertGreaterEqual(idle["samples"], 3)
        self.assertEqual(idle["elapsed_ns"], 20)
        self.assertEqual(idle["cpu_user_seconds"], .002)
        self.assertEqual(idle["cpu_system_seconds"], .003)
        self.assertEqual(idle["rss_current_bytes"], 4096)
        self.assertEqual(idle["rss_sampled_peak_bytes"], 8192)
        self.assertEqual(idle["rss_lifetime_peak_bytes"], 16_384)
        self.assertEqual(idle["physical_footprint_current_bytes"], 3072)

        self.assertEqual(load["phase"], "load")
        self.assertEqual(load["cpu_user_seconds"], 0)
        self.assertEqual(load["rss_sampled_peak_bytes"], 2048)
        self.assertIsNone(load["rss_lifetime_peak_bytes"])
        self.assertIsNone(load["physical_footprint_current_bytes"])

    def test_missing_and_regressing_fields_stay_unavailable(self):
        before = observation(1, platform="linux", cpu_user_ns=100, cpu_system_ns=None,
                             minor_page_faults=6, major_page_faults=2,
                             leader_voluntary_context_switches=7, storage_write_bytes=8192)
        after = observation(2, platform="linux", cpu_user_ns=99, cpu_system_ns=11_000, rss_current_bytes=None,
                            minor_page_faults=5, major_page_faults=2,
                            leader_voluntary_context_switches=7, storage_write_bytes=4096)
        with patch("resources.sample", side_effect=(before, after)), GroupSampler(ACTORS, 60) as sampler:
            sampler.begin("load")
            result = sampler.end()["actors"]["service"]
        self.assertIsNone(result["cpu_user_seconds"])
        self.assertIsNone(result["cpu_system_seconds"])
        self.assertIsNone(result["minor_page_faults"])
        self.assertEqual(result["major_page_faults"], 0)
        self.assertEqual(result["leader_voluntary_context_switches"], 0)
        self.assertIsNone(result["storage_write_bytes"])
        self.assertIsNone(result["rss_current_bytes"])
        self.assertIsNone(result["rss_lifetime_peak_bytes"])
        self.assertEqual(result["rss_sampled_peak_bytes"], 1024)
        self.assertIn({"scope": "cpu_user_ns", "code": "counter-regressed", "count": 1},
                      result["unavailable"])
        self.assertIn({"scope": "minor_page_faults", "code": "counter-regressed", "count": 1},
                      result["unavailable"])
        self.assertIn({"scope": "storage_write_bytes", "code": "counter-regressed", "count": 1},
                      result["unavailable"])

    def test_counters_require_both_endpoints_to_identify_the_original_child(self):
        for marker in (None, 38):
            with self.subTest(marker=marker):
                before = observation(1, platform="linux", cpu_user_ns=4, cpu_system_ns=5,
                                     minor_page_faults=9, major_page_faults=2)
                after = observation(2, platform="linux", process_start_marker=marker,
                                    cpu_user_ns=5, cpu_system_ns=6, minor_page_faults=10, major_page_faults=2)
                with patch("resources.sample", side_effect=(before, after)), GroupSampler(ACTORS, 60) as sampler:
                    sampler.begin("idle")
                    result = sampler.end()["actors"]["service"]
                self.assertIsNone(result["cpu_user_seconds"])
                self.assertIsNone(result["cpu_system_seconds"])
                for field in COUNTER_FIELDS:
                    self.assertIsNone(result[field])
                self.assertEqual(result["rss_sampled_peak_bytes"], 1024 if marker is None else None)

    def test_owner_refusal_is_reported_without_retries(self):
        reason = Reason("owner", "already-reaped-or-observed-exited")
        with patch("resources.sample", side_effect=SamplingRefused(reason)) as read:
            with GroupSampler(ACTORS, .01) as sampler:
                sampler.begin("idle")
                result = sampler.end()["actors"]["service"]
        read.assert_called_once_with(OWNED, storage_io=True)
        self.assertEqual(result["samples"], 0)
        self.assertEqual(result["unavailable"], [{"scope": reason.scope, "code": reason.code, "count": 1}])

    def test_exit_invalidates_phase_totals(self):
        before = observation(1, minor_page_faults=1, major_page_faults=0, physical_footprint_current_bytes=600)
        exited = observation(2, minor_page_faults=2, major_page_faults=1,
                             process_exited_observed=True, physical_footprint_current_bytes=800)
        with patch("resources.sample", side_effect=(before, exited)), GroupSampler(ACTORS, 60) as sampler:
            sampler.begin("load")
            report = sampler.end()
        self.assertIsNone(report["total"]["rss_current_bytes"])
        self.assertIsNone(report["total"]["rss_sampled_peak_bytes"])
        self.assertIsNone(report["total"]["physical_footprint_sampled_peak_bytes"])
        self.assertIsNone(report["actors"]["service"]["physical_footprint_sampled_peak_bytes"])
        self.assertIsNone(report["total"]["cpu_user_seconds"])
        self.assertIsNone(report["actors"]["service"]["process_identity"])
        for field in COUNTER_FIELDS:
            self.assertIsNone(report["total"][field])
        self.assertIn({"scope": "owner", "code": "exited-during-observation", "count": 1},
                      report["actors"]["service"]["unavailable"])

    def test_platform_unavailability_skips_periodic_reads(self):
        unavailable = observation(1, cpu_user_ns=None, cpu_system_ns=None, rss_current_bytes=None,
                                  process_start_marker=None, process_start_marker_unit=None,
                                  process_exited_observed=None, reasons=(Reason("platform", "missing-provider"),))
        with patch("resources.sample", return_value=unavailable), patch("resources.Thread") as thread:
            with GroupSampler(ACTORS, .01) as sampler:
                sampler.begin("idle")
                result = sampler.end()["actors"]["service"]
        thread.assert_not_called()
        self.assertEqual(result["samples"], 2)

    def test_context_cancels_and_joins_sampling_on_workload_failure(self):
        controller = current_thread()
        sampled = Event()
        worker = None

        def read(process, *, storage_io):
            nonlocal worker
            if current_thread() is not controller:
                self.assertFalse(storage_io)
                worker = current_thread()
                sampled.set()
            return observation(1)

        with patch("resources.sample", side_effect=read), self.assertRaisesRegex(RuntimeError, "workload"):
            with GroupSampler(ACTORS, .01) as sampler:
                sampler.begin("load")
                self.assertTrue(sampled.wait(1))
                raise RuntimeError("workload failed")
        self.assertIsNotNone(worker)
        self.assertFalse(worker.is_alive())


class DarwinSampleTests(unittest.TestCase):
    def setUp(self):
        native_resources._darwin_reader.cache_clear()
        self.addCleanup(native_resources._darwin_reader.cache_clear)
        self.platform = patch.object(native_resources, "sys", SimpleNamespace(platform="darwin"))
        self.platform.start()
        self.addCleanup(self.platform.stop)
        self.process = Mock(spec=Popen, pid=42, returncode=None)
        self.usage = Mock(side_effect=self.write_usage)
        self.timebase = Mock(side_effect=self.write_timebase)

    @staticmethod
    def write_usage(pid, _flavor, buffer):
        counters = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint64 * 12)).contents
        counters[2], counters[3] = pid * 5, pid * 2
        counters[8], counters[9], counters[10] = 4096, 2048, 37
        return 0

    @staticmethod
    def write_timebase(buffer):
        scale = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint32 * 2)).contents
        scale[:] = (3, 2)
        return 0

    def load(self):
        return patch.object(ctypes, "CDLL", side_effect=(SimpleNamespace(proc_pid_rusage=self.usage),
                                                      SimpleNamespace(mach_timebase_info=self.timebase)))

    def test_bindings_are_lazy_and_reused_while_each_child_is_read(self):
        with self.load() as loader:
            self.process.returncode = 0
            with self.assertRaises(SamplingRefused):
                native_resources.sample(self.process)
            loader.assert_not_called()
            self.process.returncode = None
            child = Mock(spec=Popen, pid=51, returncode=None)
            first, second = (native_resources.sample(current) for current in (self.process, child))

        self.assertEqual((first.cpu_user_ns, first.cpu_system_ns, second.cpu_user_ns), (315, 126, 382))
        self.assertEqual((first.rss_current_bytes, second.physical_footprint_current_bytes), (4096, 2048))
        self.assertIsNone(first.rss_peak_bytes)
        self.assertEqual((first.process_start_marker, second.process_start_marker), (37, 37))
        self.assertEqual([call.args[0] for call in self.usage.call_args_list], [42, 51])
        self.assertEqual(loader.call_count, 2)
        self.timebase.assert_called_once()

    def test_timebase_failure_leaves_rss_and_child_failures_are_not_cached(self):
        self.timebase.side_effect = None
        self.timebase.return_value = 3
        self.usage.side_effect = (-1,)
        with self.load():
            self.assertIsNone(native_resources.sample(self.process).rss_current_bytes)
            self.usage.side_effect = self.write_usage
            result = native_resources.sample(self.process)
        self.assertEqual(result.rss_current_bytes, 4096)
        self.assertIsNone(result.cpu_user_ns)
        self.assertIn("mach-timebase-failed", {reason.code for reason in result.reasons})
        self.timebase.assert_called_once()
        self.assertEqual(self.usage.call_count, 2)


class LinuxSampleTests(unittest.TestCase):
    def observe(self, *, minor=b"107", major=b"3", user_ticks=b"12", voluntary=b"37",
                storage=None, final_start=b"37", initial_state=b"S"):
        process = Mock(spec=Popen, pid=42, returncode=None)
        fields = [b"0"] * 22
        fields[0], fields[19] = initial_state, b"37"
        fields[7:13] = [minor, b"901", major, b"29", user_ticks, b"7"]
        stat = b"42 (fixture child)) " + b" ".join(fields)
        status = (b"Pid: 42\nVmRSS: 8 kB\nVmHWM: 9 kB\nvoluntary_ctxt_switches: " + voluntary
                  + b"\nnonvoluntary_ctxt_switches: 11\n")
        reads = [stat, status]
        paths = ["/proc/42/stat", "/proc/42/status"]
        if storage is not None and initial_state == b"S":
            paths.append("/proc/42/io")
            reads.append(storage)
            if not isinstance(storage, OSError):
                paths.append("/proc/42/stat")
                fields[19] = final_start
                reads.append(b"42 (fixture child)) " + b" ".join(fields))
        with patch.object(native_resources, "sys", SimpleNamespace(platform="linux")), \
                patch.object(native_resources, "_clock_ticks", return_value=100), \
                patch.object(native_resources, "_read", side_effect=reads) as read:
            result = native_resources.sample(process, storage_io=storage is not None)
        self.assertEqual([c.args[0] for c in read.call_args_list], paths)
        return result

    def test_faults_and_leader_switches_use_existing_reads(self):
        result = self.observe()
        self.assertEqual((result.minor_page_faults, result.major_page_faults), (107, 3))
        self.assertEqual((result.cpu_user_ns, result.cpu_system_ns), (120_000_000, 70_000_000))
        self.assertEqual(result.leader_voluntary_context_switches, 37)
        self.assertEqual(result.leader_involuntary_context_switches, 11)
        self.assertEqual(result.rss_current_bytes, 8192)
        self.assertIsNone(result.storage_read_bytes)

    def test_invalid_counters_do_not_hide_other_kernel_measurements(self):
        cases = (({"minor": b"-1"}, "minor_page_faults", (None, 3, 120_000_000)),
                 ({"major": str(1 << 64).encode("ascii")}, "major_page_faults", (107, None, 120_000_000)),
                 ({"user_ticks": b"?"}, "linux-stat", (107, 3, None)))
        for inputs, scope, expected in cases:
            with self.subTest(scope=scope):
                result = self.observe(**inputs)
                self.assertEqual((result.minor_page_faults, result.major_page_faults, result.cpu_user_ns), expected)
                self.assertIn((scope, "invalid-source"), {(r.scope, r.code) for r in result.reasons})
                self.assertEqual(result.process_start_marker, 37)

    def test_storage_io_observes_accounted_bytes_not_characters_or_cancelled_writes(self):
        result = self.observe(storage=b"rchar: 96\nwchar: 80\nread_bytes: 0\nwrite_bytes: 4096\n"
                                      b"cancelled_write_bytes: 2048\n", voluntary=b"?")
        self.assertEqual((result.storage_read_bytes, result.storage_write_bytes), (0, 4096))
        self.assertIsNone(result.leader_voluntary_context_switches)
        self.assertEqual(result.leader_involuntary_context_switches, 11)
        self.assertEqual(result.rss_current_bytes, 8192)

    def test_storage_io_refuses_unavailable_and_changed_process_endpoints(self):
        io = b"read_bytes: 4096\nwrite_bytes: 4096\n"
        for inputs, code in (({"storage": PermissionError()}, "permission-denied"),
                             ({"storage": io, "final_start": b"38"}, "endpoint-identity-changed"),
                             ({"storage": io, "initial_state": b"Z"}, "live-linux-endpoint-required")):
            with self.subTest(code=code):
                result = self.observe(**inputs)
                self.assertIsNone(result.storage_read_bytes)
                self.assertIsNone(result.storage_write_bytes)
                self.assertIn(("linux-storage-io", code), {(r.scope, r.code) for r in result.reasons})


class FreeBSDSampleTests(unittest.TestCase):
    def setUp(self):
        self.child = Mock(spec=Popen, pid=42, returncode=None)
        self.native = Mock()
        self.native.oneshot.return_value = MagicMock()
        self.native.cpu_times.return_value = SimpleNamespace(user=1.5, system=.125)
        self.native.memory_info.return_value = SimpleNamespace(rss=8192)
        self.native.create_time.return_value = 1_700_000_000.25
        self.native.status.return_value = "sleeping"
        self.provider = SimpleNamespace(Process=Mock(return_value=self.native), Error=RuntimeError,
                                        STATUS_ZOMBIE="zombie", STATUS_DEAD="dead")

    def observe(self, provider):
        with patch.object(native_resources.sys, "platform", "freebsd14"), patch.dict(sys.modules, psutil=provider):
            return native_resources.sample(self.child)

    def test_native_process_counters_preserve_identity_and_units(self):
        result = self.observe(self.provider)
        self.provider.Process.assert_called_once_with(42)
        self.native.oneshot.return_value.__enter__.assert_called_once()
        self.assertEqual(result.source, "freebsd-psutil-oneshot-v1")
        self.assertEqual((result.cpu_user_ns, result.cpu_system_ns), (1_500_000_000, 125_000_000))
        self.assertEqual(result.rss_current_bytes, 8192)
        self.assertEqual(result.process_start_marker, 1_700_000_000_250_000_000)
        self.assertFalse(result.process_exited_observed)
        self.assertIsNone(result.rss_peak_bytes)
        self.assertIsNone(result.physical_footprint_current_bytes)
        for field in COUNTER_FIELDS:
            self.assertIsNone(getattr(result, field))
        self.native.status.return_value = "zombie"
        self.assertTrue(self.observe(self.provider).process_exited_observed)

    def test_missing_provider_and_failed_read_keep_counters_unavailable(self):
        missing = self.observe(None)
        self.assertIsNone(missing.cpu_user_ns)
        self.assertIsNone(missing.rss_current_bytes)
        self.assertIn(("platform", "freebsd-psutil-unavailable"), {(r.scope, r.code) for r in missing.reasons})
        self.native.cpu_times.side_effect = RuntimeError("process disappeared")
        failed = self.observe(self.provider)
        self.assertIsNone(failed.cpu_user_ns)
        self.assertIsNone(failed.rss_current_bytes)
        self.assertIn("process-observation-failed", {r.code for r in failed.reasons})


if __name__ == "__main__":
    unittest.main()
