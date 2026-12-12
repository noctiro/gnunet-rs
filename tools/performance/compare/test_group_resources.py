"""Exercise sequential group sweeps using fake resource observations."""

from threading import Event, current_thread
import unittest
from unittest.mock import call, patch

from group_resources import GroupSampler
from native_resources import PAGE_FAULT_FIELDS, Reason
from reporting import GROUP_METRICS, command_comparison, command_peak, group_comparison, lifecycle_comparison, paired
from test_resources import observation


class GroupSamplerTests(unittest.TestCase):
    def test_readiness_snapshot_does_not_sum_independent_rss_peaks(self):
        left, right = object(), object()
        a = observation(1, pid=1, rss_current_bytes=100, rss_peak_bytes=900,
                        cpu_user_ns=30_000_000, cpu_system_ns=20_000_000)
        b = observation(2, pid=2, rss_current_bytes=200, rss_peak_bytes=800,
                        cpu_user_ns=10_000_000, cpu_system_ns=0)
        missing = Reason("pss_current_bytes", "permission-denied")
        with (patch("resources.sample", side_effect=(a, b)) as sample,
              patch("group_resources.sample_pss", side_effect=(90, missing)) as pss,
              patch("group_resources.linux_cpu_ticks", return_value=100),
              GroupSampler({"a": left, "b": right}, 60) as sampler):
            snapshot = sampler.readiness()

        self.assertEqual(sample.call_args_list, [call(left, storage_io=False), call(right, storage_io=False)])
        self.assertEqual(pss.call_args_list, [call(left, a), call(right, b)])
        self.assertEqual(snapshot["cpu_quantization_seconds"], .04)
        self.assertEqual(snapshot["total"], {"rss_current_bytes": 300, "pss_current_bytes": None,
                                            "physical_footprint_current_bytes": None,
                                            "cpu_user_seconds": .04, "cpu_system_seconds": .02})
        self.assertEqual(snapshot["actors"]["a"]["rss_lifetime_peak_bytes"], 900)
        self.assertEqual(snapshot["actors"]["b"]["rss_lifetime_peak_bytes"], 800)
        self.assertEqual(snapshot["actors"]["b"]["cpu_user_seconds"], .01)

    def test_readiness_cpu_requires_an_identified_observation_of_each_actor(self):
        a = observation(1, pid=1, cpu_user_ns=30_000_000, cpu_system_ns=20_000_000)
        b = observation(2, pid=2, cpu_user_ns=40_000_000, cpu_system_ns=50_000_000,
                        process_start_marker=None)
        with (patch("resources.sample", side_effect=(a, b)),
              patch("group_resources.sample_pss", return_value=1),
              GroupSampler({"a": object(), "b": object()}, 60) as sampler):
            snapshot = sampler.readiness()

        self.assertEqual(snapshot["total"]["rss_current_bytes"], 2048)
        self.assertIsNone(snapshot["total"]["cpu_user_seconds"])
        self.assertIsNone(snapshot["total"]["cpu_system_seconds"])
        self.assertEqual(snapshot["actors"]["b"]["unavailable"], [
            {"scope": "owner", "code": "endpoint-identity-unavailable", "count": 1}])

    def test_group_footprint_requires_samples_for_all_actors(self):
        left, right = object(), object()
        a = observation(1, pid=1, physical_footprint_current_bytes=200)
        b = observation(1, pid=2, physical_footprint_current_bytes=400)
        missing = observation(2, pid=2, physical_footprint_current_bytes=None)
        with patch("resources.sample", side_effect=(a, b, a, b, a, b, a, missing)):
            with GroupSampler({"a": left, "b": right}, 60) as sampler:
                sampler.begin("idle")
                self.assertEqual(sampler.end()["total"]["physical_footprint_current_bytes"], 600)
                sampler.begin("load")
                total = sampler.end()["total"]
        self.assertIsNone(total["physical_footprint_current_bytes"])
        self.assertEqual(total["physical_footprint_sampled_peak_bytes"], 600)
        self.assertEqual(total["physical_footprint_complete_sweeps"], 1)
        self.assertEqual(total["rss_complete_sweeps"], 2)

    def test_memory_peaks_use_complete_sweeps_and_cpu_sums_actor_deltas(self):
        left, right = object(), object()
        controller = current_thread()
        workers = set()
        after_partial = Event()
        endpoints = {
            left: iter((observation(1, pid=1, rss_current_bytes=100, physical_footprint_current_bytes=800),
                        observation(10, pid=1, cpu_user_ns=1_000_000_000, rss_current_bytes=220,
                                    physical_footprint_current_bytes=220))),
            right: iter((observation(2, pid=2, rss_current_bytes=40, physical_footprint_current_bytes=40),
                         observation(11, pid=2, cpu_user_ns=2_000_000_000, rss_current_bytes=180,
                                     physical_footprint_current_bytes=180))),
        }
        periodic = iter((
            (left, observation(3, pid=1, rss_current_bytes=400, physical_footprint_current_bytes=200)),
            (right, observation(4, pid=2, rss_current_bytes=80, physical_footprint_current_bytes=800)),
            (left, observation(5, pid=1, rss_current_bytes=None)),
            (right, observation(6, pid=2, rss_current_bytes=1000, physical_footprint_current_bytes=2000)),
        ))

        def read(process, *, storage_io):
            if current_thread() is controller:
                self.assertTrue(storage_io)
                return next(endpoints[process])
            self.assertFalse(storage_io)
            workers.add(current_thread())
            entry = next(periodic, None)
            if entry is None:
                return observation(8, pid=1 if process is left else 2, rss_current_bytes=None)
            expected, value = entry
            self.assertIs(process, expected)
            if value.observed_monotonic_ns == 6:
                after_partial.set()
            return value

        with patch("resources.sample", side_effect=read), GroupSampler({"a": left, "b": right}, .01) as sampler:
            sampler.begin("exchange")
            self.assertTrue(after_partial.wait(1))
            report = sampler.end()

        self.assertEqual(len(workers), 1)
        self.assertEqual(report["phase"], "exchange")
        self.assertEqual(report["actors"]["a"]["rss_sampled_peak_bytes"], 400)
        self.assertEqual(report["actors"]["b"]["rss_sampled_peak_bytes"], 1000)
        self.assertEqual(report["total"]["rss_current_bytes"], 400)
        self.assertEqual(report["total"]["rss_sampled_peak_bytes"], 480)
        self.assertEqual(report["total"]["rss_complete_sweeps"], 3)
        self.assertEqual(report["actors"]["a"]["physical_footprint_sampled_peak_bytes"], 800)
        self.assertEqual(report["actors"]["b"]["physical_footprint_sampled_peak_bytes"], 2000)
        self.assertEqual(report["total"]["physical_footprint_sampled_peak_bytes"], 1000)
        self.assertEqual(report["total"]["physical_footprint_complete_sweeps"], 3)
        self.assertGreaterEqual(report["total"]["sweeps"], 4)
        self.assertEqual(report["total"]["cpu_user_seconds"], 3)

    def test_missing_final_metric_is_never_a_partial_total(self):
        left, right = object(), object()
        baseline = 1 << 63
        samples = (
            observation(1, pid=1, platform="linux", rss_current_bytes=100,
                        minor_page_faults=baseline, major_page_faults=3,
                        leader_involuntary_context_switches=2, storage_read_bytes=11),
            observation(2, pid=2, platform="linux", rss_current_bytes=200,
                        minor_page_faults=99, major_page_faults=0,
                        leader_involuntary_context_switches=9, storage_read_bytes=5),
            observation(10, pid=1, platform="linux", cpu_system_ns=300, rss_current_bytes=120,
                        minor_page_faults=baseline + 2, major_page_faults=3,
                        leader_involuntary_context_switches=3, storage_read_bytes=16),
            observation(11, pid=2, platform="linux", cpu_user_ns=None, cpu_system_ns=700, rss_current_bytes=None,
                        minor_page_faults=103, leader_involuntary_context_switches=11),
        )
        with patch("resources.sample", side_effect=samples), GroupSampler({"a": left, "b": right}, 60) as sampler:
            sampler.begin("idle")
            report = sampler.end()
        self.assertIsNone(report["total"]["cpu_user_seconds"])
        self.assertAlmostEqual(report["total"]["cpu_system_seconds"], .000001)
        self.assertEqual(report["total"]["minor_page_faults"], 6)
        self.assertIs(type(report["total"]["minor_page_faults"]), int)
        self.assertEqual(report["actors"]["a"]["major_page_faults"], 0)
        self.assertIsNone(report["total"]["major_page_faults"])
        self.assertEqual(report["total"]["leader_involuntary_context_switches"], 3)
        self.assertEqual(report["actors"]["a"]["storage_read_bytes"], 5)
        self.assertIsNone(report["total"]["storage_read_bytes"])
        self.assertIsNone(report["total"]["rss_current_bytes"])
        self.assertEqual(report["total"]["rss_sampled_peak_bytes"], 300)
        self.assertIsNone(report["total"]["physical_footprint_sampled_peak_bytes"])
        self.assertEqual(report["total"]["physical_footprint_complete_sweeps"], 0)

    def test_rejects_empty_groups_and_duplicate_owners(self):
        process = object()
        for actors in ({}, {"a": process, "b": process}):
            with self.subTest(actors=actors), self.assertRaises(ValueError):
                GroupSampler(actors, .05)

    def test_pss_is_opt_in_and_does_not_change_other_endpoints(self):
        left, right = object(), object()
        endpoints = {left: observation(1, pid=1), right: observation(2, pid=2)}
        exhausted = Reason("pss_current_bytes", "permission-denied")
        measurements = iter((400, 600, 401, exhausted))
        reads = []

        def rss(process, *, storage_io):
            reads.append(("rss", process))
            return endpoints[process]

        def pss(process, endpoint):
            self.assertIs(current_thread(), controller)
            self.assertIs(endpoint, endpoints[process])
            reads.append(("pss", process))
            return next(measurements)

        controller = current_thread()
        with patch("resources.sample", side_effect=rss), patch("group_resources.sample_pss", side_effect=pss):
            with GroupSampler({"a": left, "b": right}, 60) as sampler:
                sampler.begin("idle")
                self.assertIsNone(sampler.end()["total"]["pss_current_bytes"])
                self.assertTrue(all(metric == "rss" for metric, _ in reads))
                sampler.begin("load")
                full = sampler.end(endpoint_pss=True)
                sampler.begin("load")
                partial = sampler.end(endpoint_pss=True)

        self.assertEqual(reads[-4:], [("rss", left), ("rss", right), ("pss", left), ("pss", right)])
        self.assertEqual(full["total"]["pss_current_bytes"], 1000)
        self.assertEqual(partial["actors"]["a"]["pss_current_bytes"], 401)
        self.assertIsNone(partial["total"]["pss_current_bytes"])
        self.assertEqual(partial["total"]["rss_current_bytes"], 2048)
        self.assertIn({"scope": exhausted.scope, "code": exhausted.code, "count": 1},
                      partial["actors"]["b"]["unavailable"])


class ComparisonTests(unittest.TestCase):
    def test_floating_point_rounding_at_the_cpu_tick_limit_cannot_enable_a_ratio(self):
        def backend(user, system, allowance):
            return {"total": dict.fromkeys(GROUP_METRICS, 0) | {
                        "cpu_user_seconds": user, "cpu_system_seconds": system},
                    "cpu_quantization_seconds": allowance}

        trials = [{"backends": {"c": backend(.1, .02, .12), "rust": backend(.3, .1, .04)}},
                  {"backends": {"c": backend(.11, .02, .12), "rust": backend(.3, .1, .04)}}]
        result = group_comparison(trials, lambda row: row)["cpu_total_seconds"]
        self.assertEqual(result["matched_trials"], 2)
        self.assertEqual(result["ratio_trials"], 1)
        self.assertIsNone(result["paired_rust_over_c"][0])
        self.assertAlmostEqual(result["paired_rust_over_c"][1], .4 / .13)

    def test_cpu_attribution_uses_its_own_resolution_at_readiness_and_during_phases(self):
        def backend(user, system, allowance):
            total = dict.fromkeys(GROUP_METRICS, 0) | {
                "cpu_user_seconds": user, "cpu_system_seconds": system,
            }
            phase = {"total": total, "cpu_quantization_seconds": allowance}
            return {"readiness_resources": phase, "idle_resources": phase,
                    "postload_idle_resources": phase, "graceful_stop_ns": 1, "timed": phase}

        trials = [{"backends": {"c": backend(.04, .01, .04), "rust": backend(.08, 0, .02)}},
                  {"backends": {"c": backend(.02, .04, .04), "rust": backend(.04, .02, .02)}},
                  {"backends": {"c": backend(.00002, .00002, None), "rust": backend(.00004, .00001, None)}}]
        lifecycle = lifecycle_comparison(trials)
        for name, result in (("readiness", lifecycle["readiness_resources"]),
                             ("idle", lifecycle["idle_resources"]),
                             ("timed", group_comparison(trials, lambda row: row["timed"]))):
            with self.subTest(phase=name):
                self.assertEqual(result["cpu_user_seconds"]["paired_rust_over_c"], [2, None, 2])
                self.assertEqual(result["cpu_system_seconds"]["paired_rust_over_c"], [None, .5, .5])
                self.assertEqual(result["cpu_user_seconds"]["matched_trials"], 3)
                self.assertEqual(result["cpu_system_seconds"]["matched_trials"], 3)
                self.assertEqual(result["cpu_total_seconds"]["ratio_trials"], 3)

    def test_only_fully_explained_missing_peaks_are_counted_once_per_trial(self):
        observed = {"peak": 1024}
        missing = {"peak": None}
        zero = {"peak": None, "rss_unavailable": "freebsd-zero-ru_maxrss"}
        trials = [{"c": first, "rust": second} for first, second in
                  ((observed, observed), (zero, zero), (zero, observed), (zero, missing))]
        result = command_peak(trials, "peak")
        self.assertEqual(result["freebsd_zero_rss_trials"], 2)
        self.assertEqual(result["matched_trials"], 1)
        self.assertEqual(result["paired_rust_over_c"], [1, None, None, None])

    def test_command_comparison_keeps_user_and_system_cpu(self):
        def command(user, system):
            return {"wall_seconds": {"median": 1}, "cpu_seconds_mean": {
                "total": user + system, "user": user, "system": system,
            }, "peak_resident_bytes_median": None, "peak_resident_bytes_max": None}

        result = command_comparison([{"c": command(.0625, .125), "rust": command(.03125, .25)}])
        self.assertEqual(result["cpu_user_seconds"]["median_rust_over_c"], .5)
        self.assertEqual(result["cpu_system_seconds"]["median_rust_over_c"], 2)
        self.assertEqual(result["cpu_seconds_mean"]["c_median"], .1875)
        self.assertEqual(result["cpu_seconds_mean"]["rust_median"], .28125)

    def test_readiness_cpu_uses_paired_coverage_and_the_group_clock_allowance(self):
        def backend(cpu):
            total = dict.fromkeys(GROUP_METRICS, 0) | {"cpu_user_seconds": cpu}
            phase = {"total": total, "cpu_quantization_seconds": .02}
            return {"readiness_resources": phase, "idle_resources": phase,
                    "postload_idle_resources": phase, "graceful_stop_ns": 1}

        trials = [{"backends": {"c": backend(.08), "rust": backend(.04)}},
                  {"backends": {"c": backend(.04), "rust": backend(.01)}}]
        stats = lifecycle_comparison(trials)["readiness_resources"]["cpu_total_seconds"]
        self.assertEqual(stats["paired_rust_over_c"], [.5, None])
        self.assertEqual((stats["matched_trials"], stats["ratio_trials"]), (2, 1))

    def test_medians_use_only_complete_pairs_even_with_a_zero_denominator(self):
        row = paired([5, 800, None, 0], [10, None, 200, 7])
        self.assertEqual(row["c_median"], 2.5)
        self.assertEqual(row["rust_median"], 8.5)
        self.assertEqual(row["median_rust_over_c"], 2)
        self.assertEqual((row["matched_trials"], row["total_trials"]), (2, 4))
        self.assertEqual(row["paired_rust_over_c"], [2, None, None, None])

    def test_idle_memory_change_compares_matched_checkpoints_of_original_processes(self):
        original = (42, "linux", "procfs", 1, "ticks")
        restarted = (42, "linux", "procfs", 2, "ticks")

        def backend(before, after, *, final_identity=original, final_pss=True):
            def phase(rss, identity, *, pss=True):
                total = dict.fromkeys(GROUP_METRICS) | {
                    "rss_current_bytes": rss, "pss_current_bytes": rss // 2 if pss else None,
                }
                return {"total": total, "actors": {"service": {"process_identity": identity}}}

            initial, final = phase(before, original), phase(after, final_identity, pss=final_pss)
            return {"readiness_resources": initial, "idle_resources": initial,
                    "postload_idle_resources": final, "graceful_stop_ns": 1}

        trials = [{"backends": {"c": backend(100, 350), "rust": backend(180, 150)}},
                  {"backends": {"c": backend(200, 270, final_pss=False), "rust": backend(200, 150)}},
                  {"backends": {"c": backend(400, 420), "rust": backend(220, 150)}},
                  {"backends": {"c": backend(0, 1_000, final_identity=restarted), "rust": backend(0, 1_000)}},
                  {"backends": {"c": backend(0, 1_000), "rust": backend(0, 1_000, final_identity=None)}}]
        change = lifecycle_comparison(trials)["idle_memory_change"]
        rss = change["rss_current_bytes"]
        self.assertEqual((rss["c_median"], rss["rust_median"]), (70, -50))
        self.assertEqual((rss["matched_trials"], rss["total_trials"], rss["ratio_trials"]), (3, 5, 0))
        self.assertIsNone(rss["median_rust_over_c"])
        pss = change["pss_current_bytes"]
        self.assertEqual((pss["c_median"], pss["rust_median"], pss["matched_trials"]), (67.5, -25, 2))
        self.assertEqual(change["physical_footprint_current_bytes"]["matched_trials"], 0)

    def test_cpu_cost_is_normalized_per_verified_exchange(self):
        def backend(cpu, count):
            total = dict.fromkeys(GROUP_METRICS, 0)
            return {"resources": {"total": total | {"cpu_user_seconds": cpu}}, "count": count}

        trials = [{"backends": {"c": backend(.2, 1000), "rust": backend(.1, 1000)}},
                  {"backends": {"c": backend(None, 1000), "rust": backend(.01, 1000)}},
                  {"backends": {"c": backend(.2, 0), "rust": backend(.3, 1000)}}]
        stats = group_comparison(trials, lambda row: row["resources"], completed=lambda row: row["count"])
        self.assertEqual(stats["cpu_ns_per_operation"]["c_median"], 200_000)
        self.assertEqual(stats["cpu_ns_per_operation"]["rust_median"], 100_000)
        self.assertEqual(stats["cpu_ns_per_operation"]["median_rust_over_c"], .5)
        self.assertEqual(stats["cpu_ns_per_operation"]["matched_trials"], 1)
        self.assertEqual(stats["cpu_total_seconds"]["matched_trials"], 2)

    def test_linux_cpu_ratio_omits_a_pair_within_quantization_of_either_group(self):
        def backend(cpu, allowance):
            total = dict.fromkeys(GROUP_METRICS, 0) | {"cpu_user_seconds": cpu, "rss_complete_sweeps": 3}
            return {"total": total, "cpu_quantization_seconds": allowance, "observation_elapsed_ns": 200_000_000}

        trials = [{"backends": {"c": backend(.05, .06), "rust": backend(.04, .02)}},
                  {"backends": {"c": backend(.1, .06), "rust": backend(.02, .02)}},
                  {"backends": {"c": backend(.1, .06), "rust": backend(.03, .02)}}]
        stats = group_comparison(trials, lambda row: row, completed=lambda _row: 1000)
        self.assertEqual(stats["cpu_total_seconds"]["paired_rust_over_c"], [None, None, .3])
        self.assertEqual(stats["cpu_ns_per_operation"]["matched_trials"], 3)
        self.assertEqual(stats["cpu_ns_per_operation"]["ratio_trials"], 1)
        self.assertEqual(stats["rss_complete_sweeps"]["c_median"], 3)
        self.assertEqual(stats["observation_elapsed_ns"]["rust_median"], 200_000_000)

    def test_page_fault_summaries_keep_zero_and_skip_unavailable_pairs(self):
        def backend(minor, major):
            total = dict.fromkeys(GROUP_METRICS) | dict(zip(PAGE_FAULT_FIELDS, (minor, major), strict=True))
            return {"total": total}

        trials = [{"backends": {"c": backend(9, 0), "rust": backend(3, 1)}},
                  {"backends": {"c": backend(None, 2), "rust": backend(900, None)}}]
        result = group_comparison(trials, lambda row: row)
        self.assertEqual(result["minor_page_faults"]["rust_median"], 3)
        self.assertEqual(result["minor_page_faults"]["matched_trials"], 1)
        self.assertEqual(result["major_page_faults"]["c_median"], 0)
        self.assertEqual(result["major_page_faults"]["matched_trials"], 1)
        self.assertEqual(result["major_page_faults"]["ratio_trials"], 0)


if __name__ == "__main__":
    unittest.main()
