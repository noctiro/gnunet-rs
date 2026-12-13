"""Verify that selecting an isolated suite retains the same comparison cases."""
import unittest

from local_ipc import NAT_REPORTS, NATIVE_REPORTS
from matrix import ARM_WORKLOADS, GNS_WORKLOADS, WORKLOADS, freebsd_matrix, host_jobs, matrix as host_matrix, portable_suites
from peer_cases import TRANSPORTS


LINUX = "linux-x64"
MACOS = "macos-arm64"
NATIVE_HOSTS = tuple(
    {"name": target, "target": target, "runner": runner, "system": system, "machine": target.split("-")[0]}
    for runner, system, target in (
        (LINUX, "Linux", "x86_64-unknown-linux-gnu"),
        ("linux-arm64", "Linux", "aarch64-unknown-linux-gnu"),
        (MACOS, "Darwin", "aarch64-apple-darwin"),
        ("macos-intel", "Darwin", "x86_64-apple-darwin"),
    )
)
DESKTOP = {"include": [*NATIVE_HOSTS, {"name": "windows", "system": "Windows"}]}


def matrix(workload):
    return host_matrix(workload, DESKTOP)


def selections(workload):
    return {(job["runner"], job["suite"], report)
            for job in matrix(workload)["include"] for report in job["reports"].split()}


class Workloads(unittest.TestCase):
    def test_local_jobs_are_the_host_subset_of_each_ci_selection(self):
        for workload in WORKLOADS:
            jobs = matrix(workload)["include"]
            for host in NATIVE_HOSTS:
                target = host["target"]
                with self.subTest(workload=workload, target=target):
                    selected = [job for job in jobs if job["target"] == target]
                    if selected:
                        self.assertEqual(host_jobs(workload, DESKTOP, target), selected)
                    else:
                        with self.assertRaisesRegex(ValueError, "not supported"):
                            host_jobs(workload, DESKTOP, target)

    def test_freebsd_local_selection_does_not_repeat_suites_per_guest_release(self):
        target = "x86_64-unknown-freebsd"
        hosts = [{"system": "FreeBSD", "target": target, "release": release} for release in ("14.5", "15.1")]
        desktop = {"include": [*NATIVE_HOSTS, *hosts]}
        jobs = host_jobs("all", desktop, target)
        self.assertEqual([job["suite"] for job in jobs], ["ipc", "fs", "cli"])
        self.assertEqual([job["psutil"] for job in jobs], [True, True, False])
        with self.assertRaisesRegex(ValueError, "not supported"):
            host_jobs("tcp-paced", desktop, target)

    def test_darwin_build_and_ipc_budgets_do_not_extend_other_jobs(self):
        for job in matrix("all")["include"]:
            self.assertEqual(job["timeout_minutes"] - job["suite_minutes"], 15)
            if job["suite"] in ("fs", "ipc", "cli"):
                budgets = {"ipc": 90, "fs": 120} if job["target"].endswith("darwin") else {}
                self.assertEqual(job["suite_minutes"], budgets.get(job["suite"], 45))
            elif job["suite"] == "peers":
                self.assertEqual(job["suite_minutes"], 90 * len(TRANSPORTS))

    def test_all_covers_every_individually_selectable_case(self):
        all_cases = selections("all")
        self.assertEqual(all_cases, set.union(*(selections(name) for name in WORKLOADS if name != "all")))
        jobs = matrix("all")["include"]
        self.assertEqual(len(jobs), len({(job["name"], job["suite"]) for job in jobs}))

    def test_allocation_only_does_not_select_native_timing(self):
        for name in ("ipc-allocations", "fs-allocations"):
            with self.subTest(name=name):
                [job] = matrix(name)["include"]
                self.assertTrue(job["heap"])
                self.assertFalse(job["native"])

    def test_identity_runs_with_native_ipc_using_the_namestore_reference_scope(self):
        jobs = matrix("ipc")["include"]
        self.assertEqual({job["scope"] for job in jobs}, {"performance-ipc", "performance-local-ipc"})
        self.assertTrue(all("identity" in job["reports"].split() for job in jobs))
        self.assertTrue(all("identity" not in job["reports"].split()
                            for job in matrix("ipc-allocations")["include"]))

    def test_watch_and_cli_comparisons_are_selected_for_native_ipc_only(self):
        for job in matrix("ipc")["include"]:
            self.assertIn("statistics-watch", job["reports"].split())
            self.assertTrue(job["hyperfine"])
        for job in matrix("ipc-allocations")["include"]:
            self.assertNotIn("statistics-watch", job["reports"].split())
            self.assertFalse(job["hyperfine"])

    def test_nat_uses_the_same_linux_cases_alone_and_with_native_ipc(self):
        [nat] = matrix("nat")["include"]
        self.assertEqual((nat["runner"], nat["suite"], nat["scope"]), (LINUX, "ipc", "nat"))
        self.assertEqual(nat["reports"].split(), list(NAT_REPORTS))
        self.assertEqual(nat["reference_options"], "--with-nat")
        self.assertTrue(nat["nat"])
        self.assertFalse(nat["native"] or nat["heap"] or nat["hyperfine"])
        for workload in ("ipc", "all"):
            jobs = [job for job in matrix(workload)["include"] if job["suite"] == "ipc"]
            [full] = [job for job in jobs if job["scope"] == "performance-ipc"]
            self.assertTrue(full["nat"])
            self.assertTrue(full["resolver"])
            self.assertTrue({"--with-nat", "--with-resolver"} <= set(full["reference_options"].split()))
            self.assertTrue(set(NAT_REPORTS) <= set(full["reports"].split()))
            for job in jobs:
                if job is not full:
                    self.assertTrue(set(NAT_REPORTS).isdisjoint(job["reports"].split()))
        self.assertEqual(portable_suites("nat"), ())

    def test_core_and_cadet_payload_sizes_run_on_each_native_ipc_runner(self):
        cases = {f"{owner}-local-{size}" for owner in ("core", "cadet") for size in ("small", "large")}
        jobs = matrix("ipc")["include"]
        self.assertEqual({job["target"] for job in jobs}, {host["target"] for host in NATIVE_HOSTS})
        for job in jobs:
            self.assertTrue(cases <= set(job["reports"].split()))
        for job in matrix("ipc-allocations")["include"]:
            self.assertTrue(cases.isdisjoint(job["reports"].split()))

    def test_command_cases_run_on_each_native_runner(self):
        for selection, reports in (
            ("base32", ["base32-encode-64", "base32-decode-64", "base32-encode-1048577", "base32-decode-1048577"]),
            ("ecc", ["ecc-1", "ecc-1024"]),
        ):
            with self.subTest(selection=selection):
                jobs = matrix(selection)["include"]
                self.assertCountEqual([(job["name"], job["runner"], job["target"]) for job in jobs],
                                      [(host["name"], host["runner"], host["target"]) for host in NATIVE_HOSTS])
                for job in jobs:
                    self.assertTrue(job["hyperfine"])
                    self.assertEqual(job["suite"], "cli")
                    self.assertEqual(job["scope"], selection)
                    self.assertEqual(job["reports"].split(), reports)
        combined = [job for job in matrix("all")["include"] if job["suite"] == "cli"]
        self.assertEqual(len(combined), len(NATIVE_HOSTS))
        self.assertTrue(all(job["scope"] == "performance-cli" for job in combined))

    def test_secondary_architectures_run_only_portable_suites(self):
        for target in ("aarch64-unknown-linux-gnu", "x86_64-apple-darwin"):
            with self.subTest(target=target):
                jobs = {job["suite"]: job for job in matrix("all")["include"] if job["target"] == target}
                self.assertEqual(jobs.keys(), {"cli", "fs", "ipc"})
                ipc = jobs["ipc"]
                self.assertEqual(ipc["scope"], "performance-local-ipc")
                self.assertEqual(ipc["reports"].split(), list(NATIVE_REPORTS))
                self.assertTrue(ipc["native"] and ipc["hyperfine"])
                self.assertFalse(ipc["heap"] or ipc.get("nat"))

    def test_arm_modes_share_one_reference_scope_and_install_only_required_tools(self):
        for profile in ARM_WORKLOADS:
            with self.subTest(profile=profile):
                [job] = matrix(profile)["include"]
                self.assertEqual((job["runner"], job["scope"], job["reports"]), (LINUX, "arm", profile))
                self.assertEqual(job["hyperfine"], profile == "arm-lifecycle")
                self.assertFalse(job["heap"])
        [combined] = [job for job in matrix("all")["include"] if job["suite"] == "arm"]
        self.assertEqual(combined["reports"].split(), list(ARM_WORKLOADS))

    def test_fs_content_shares_the_reference_scope_without_selecting_scans(self):
        jobs = matrix("fs-content")["include"]
        self.assertCountEqual([job["target"] for job in jobs], [host["target"] for host in NATIVE_HOSTS])
        for job in jobs:
            self.assertEqual(job["scope"], "fs-scan")
            self.assertTrue(job["hyperfine"])
            self.assertFalse(job["heap"])
            self.assertEqual(job["reports"].split(), ["fs-content-1024", "fs-content-4194305"])

    def test_fs_publish_adds_datastore_without_selecting_other_fs_cases(self):
        jobs = matrix("fs-publish")["include"]
        self.assertCountEqual([job["target"] for job in jobs], [host["target"] for host in NATIVE_HOSTS])
        for job in jobs:
            self.assertEqual(job["scope"], "fs-publish")
            self.assertEqual(job["reports"].split(), ["fs-publish-1024", "fs-publish-4194305"])
            self.assertFalse(job["hyperfine"] or job["heap"])

    def test_fs_download_uses_a_common_reference_scope_on_native_runners(self):
        jobs = matrix("fs-download")["include"]
        self.assertCountEqual([job["target"] for job in jobs], [host["target"] for host in NATIVE_HOSTS])
        for job in jobs:
            self.assertEqual(job["scope"], "fs-download")
            self.assertEqual(job["reports"].split(), ["fs-download-1024", "fs-download-4194305"])
            self.assertFalse(job["hyperfine"] or job["heap"])
        self.assertTrue(all(job["scope"] == "fs-native" for job in matrix("all")["include"] if job["suite"] == "fs"))

    def test_peer_suites_select_isolated_transports_and_loads(self):
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                [job] = matrix(f"{transport}-peers")["include"]
                self.assertEqual((job["runner"], job["suite"]), (LINUX, "peers"))
                self.assertEqual(job["reference_options"], f"--with-peer-{transport}")
                self.assertEqual(job["reports"].split(), [f"peer-{transport}-{case}"
                                                         for case in ("latency", "throughput", "rust-uncorked")])

    def test_paced_traffic_reuses_each_transports_reference_build(self):
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                [job] = matrix(f"{transport}-paced")["include"]
                self.assertEqual(job["reference_options"], f"--with-peer-{transport}")
                self.assertEqual(job["reports"].split(), [f"peer-{transport}-paced-{rate}" for rate in (500, 2_000, 8_000)])
                self.assertTrue(job["native"])
                self.assertFalse(job["heap"])

    def test_mixed_peer_traffic_reuses_the_native_transport_actors(self):
        for transport in TRANSPORTS:
            with self.subTest(transport=transport):
                [job] = matrix(f"{transport}-mixed")["include"]
                self.assertEqual(job["runner"], LINUX)
                self.assertEqual(job["reference_options"], f"--with-peer-{transport}")
                self.assertEqual(job["reports"], f"peer-{transport}-mixed")
                self.assertTrue(job["native"])
                self.assertFalse(job["heap"])

    def test_gns_requests_hyperfine_for_the_public_clients(self):
        [job] = matrix("gns-local")["include"]
        self.assertEqual((job["suite"], job["scope"], job["reports"]), ("gns", "gns", "gns-local"))
        self.assertTrue(job["hyperfine"])

    def test_dht_writes_use_the_same_build_but_their_own_report(self):
        [reads] = matrix("dht-cache")["include"]
        [writes] = matrix("dht-put-get")["include"]
        self.assertEqual((writes["runner"], writes["scope"], writes["suite"]), (LINUX, "dht", "dht"))
        self.assertEqual(writes["scope"], reads["scope"])
        self.assertEqual(writes["reports"], "dht-put-get-heap")

    def test_delegated_gns_uses_the_same_deployment_without_hyperfine(self):
        [delegated] = matrix("gns-delegated")["include"]
        self.assertEqual(delegated["runner"], LINUX)
        self.assertEqual((delegated["suite"], delegated["scope"], delegated["reports"]),
                         ("gns", "gns", "gns-delegated"))
        self.assertFalse(delegated["hyperfine"])
        [combined] = [job for job in matrix("all")["include"] if job["suite"] == "gns"]
        self.assertEqual(combined["reports"].split(), list(GNS_WORKLOADS))
        self.assertTrue(combined["hyperfine"])

    def test_freebsd_builds_and_installs_only_the_selected_prerequisites(self):
        cases = {
            "base32": (("--with-base32",), {"hyperfine"}),
            "ecc": (("--with-ecc",), {"hyperfine"}),
            "fs-scan": (("--with-fs-scan-benchmark",), {"hyperfine"}),
            "fs-content": (("--with-fs-scan-benchmark",), {"hyperfine"}),
            "fs-publish": (("--with-fs-scan-benchmark", "--with-datastore"), {"psutil"}),
            "fs-download": (("--with-fs-download-benchmark", "--with-datastore"), {"psutil"}),
        }
        for workload, (options, tools) in cases.items():
            with self.subTest(workload=workload):
                [guest] = portable_suites(workload)
                self.assertEqual(guest.reference_options, options)
                self.assertEqual(set(guest.tools), tools)
        [ipc] = portable_suites("ipc")
        self.assertIn("--with-cadet", ipc.reference_options)
        self.assertNotIn("--with-resolver", ipc.reference_options)
        self.assertEqual(set(ipc.tools), {"hyperfine", "psutil"})
        [combined_ipc, combined_fs, combined_cli] = portable_suites("all")
        self.assertEqual(combined_ipc, ipc)
        fs_options = {option for name, (options, _) in cases.items() if name.startswith("fs-") for option in options}
        self.assertCountEqual(combined_fs.reference_options, fs_options)
        self.assertEqual(set(combined_fs.tools), {"hyperfine", "psutil"})
        self.assertEqual(combined_cli.reference_options, ("--with-base32", "--with-ecc"))
        self.assertEqual(combined_cli.reports, portable_suites("base32")[0].reports + portable_suites("ecc")[0].reports)

    def test_each_selected_suite_gets_its_own_job_on_each_freebsd_release(self):
        hosts = [{"name": "freebsd-1", "system": "FreeBSD"}, {"name": "freebsd-2", "system": "FreeBSD"}]
        desktop = {"include": [*hosts, {"name": "linux", "system": "Linux"}]}
        all_jobs = freebsd_matrix("all", desktop)["include"]
        self.assertCountEqual(all_jobs, [{**host, "suite": suite, "psutil": psutil}
                                         for host in hosts for suite, psutil in (("ipc", True), ("fs", True), ("cli", False))])
        self.assertEqual(freebsd_matrix("fs-publish", desktop)["include"],
                         [{**host, "suite": "fs", "psutil": True} for host in hosts])
        self.assertEqual(freebsd_matrix("ipc-allocations", desktop)["include"], [])
        with self.assertRaisesRegex(ValueError, "no FreeBSD guest"):
            freebsd_matrix("all", {"include": []})

    def test_combined_peer_workloads_share_one_job_and_c_build(self):
        for workload in ("all", "peer-allocations"):
            with self.subTest(workload=workload):
                [job] = [job for job in matrix(workload)["include"] if job["suite"] == "peers"]
                self.assertEqual(job["runner"], LINUX)
                self.assertEqual(job["reference_options"].split(), [f"--with-peer-{t}" for t in TRANSPORTS])
                self.assertTrue(job["heap"])
                self.assertEqual(job["native"], workload == "all")
                for transport in TRANSPORTS:
                    self.assertEqual(f"peer-{transport}-rust-uncorked" in job["reports"].split(), workload == "all")
                if workload == "peer-allocations":
                    self.assertEqual(job["reports"].split(), [f"peer-{t}-allocations" for t in TRANSPORTS])
