"""Check release bundle publication and workflow artifact intake."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_evidence
from release_evidence import collect_bundles, gate_command


class ReleaseEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def bundle(self, path):
        bundle = self.root / path
        bundle.mkdir(parents=True)
        (bundle / "index.json").write_text("{}", encoding="utf-8")
        return bundle

    def test_the_only_downloaded_artifact_contributes_every_available_direction(self):
        expected = [self.bundle("pinned/Rust-to-C"), self.bundle("published/C-to-Rust")]
        self.assertEqual(collect_bundles(self.root), expected)

    def test_separate_artifacts_keep_independent_bundle_roots(self):
        expected = [
            self.bundle("daemon-release-evidence/peer-udp-ipv4/pinned/C-to-Rust"),
            self.bundle("daemon-release-evidence/peer-udp-ipv6/pinned/C-to-Rust"),
            self.bundle("resolver-forward-hosts-release-evidence/pinned/C-to-Rust"),
            self.bundle("statistics-watch-release-evidence/pinned/C-to-Rust"),
        ]
        self.assertEqual(collect_bundles(self.root), expected)

    def test_aggregate_as_the_only_download_has_no_artifact_name_layer(self):
        expected = [self.bundle("arm-explicit-lifecycle/published/Rust-to-C"),
                    self.bundle("pils-operations/pinned/C-to-Rust")]
        self.assertEqual(collect_bundles(self.root), expected)

    def test_unknown_daemon_profile_is_rejected_even_with_valid_profiles(self):
        self.bundle("daemon-release-evidence/arm-explicit-lifecycle/pinned/C-to-Rust")
        self.bundle("daemon-release-evidence/unknown/pinned/C-to-Rust")
        with self.assertRaisesRegex(ValueError, "unexpected release evidence directory"):
            collect_bundles(self.root)

    def test_mixed_layout_does_not_hide_unexpected_members(self):
        self.bundle("pinned/C-to-Rust")
        self.bundle("statistics-storage-release-evidence/published/Rust-to-C")
        with self.assertRaisesRegex(ValueError, "unexpected release evidence directory"):
            collect_bundles(self.root)

    def test_arbitrary_nesting_is_not_a_bundle(self):
        self.bundle("statistics-watch-release-evidence/pinned/C-to-Rust/extra")
        with self.assertRaisesRegex(ValueError, "missing regular release evidence index"):
            collect_bundles(self.root)

    def test_absent_and_empty_downloads_have_no_bundles(self):
        self.assertEqual(collect_bundles(self.root / "not-downloaded"), [])
        self.assertEqual(collect_bundles(self.root), [])

    def test_empty_run_stays_strict_and_reports_pending_slots_without_reading_default_evidence(self):
        env = os.environ.copy()
        env.pop("GNUNET_REFERENCE_SOURCE", None)
        env["GNUNET_RELEASE_EVIDENCE_INDEX"] = str(self.root / "missing.json")
        result = subprocess.run(gate_command([], strict=True), env=env, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["integrity_checked_receipts"], 0)
        self.assertEqual(report["verified_evidence_slots"], [])
        self.assertFalse(report["release_ready"])
        self.assertTrue(report["pending_evidence_slots"])

    def test_each_registered_publication_has_reviewed_slots(self):
        env = os.environ.copy()
        env.pop("GNUNET_REFERENCE_SOURCE", None)
        result = subprocess.run(gate_command([]), env=env, capture_output=True, check=True)
        slots = {
            (row["case"], row["profile"], row["adapter"], row["direction"], "published_release" in row)
            for row in json.loads(result.stdout)["pending_evidence_slots"]
        }
        self.assertEqual({publication.build for publication in release_evidence.PUBLICATIONS.values()},
                         set(release_evidence.REVIEWED_BUILDS.values()))
        for name, publication in release_evidence.PUBLICATIONS.items():
            for direction in publication.directions:
                with self.subTest(name=name, direction=direction.name):
                    key = (publication.case, publication.profile, publication.adapter, direction.name)
                    self.assertIn((*key, False), slots)
                    self.assertIn((*key, True), slots)

    def test_publication_keeps_each_verified_slot_when_another_direction_fails(self):
        contracts = {
            "arm": ("arm.explicit-lifecycle:case:1", "arm-explicit-lifecycle-linux",
                    "arm-private-unix-explicit-lifecycle", ("C-to-Rust", "Rust-to-C")),
            "arm_activation": ("startup.service-activation:case:1", "arm-activation-linux",
                               "arm-private-unix-on-demand", ("C-to-Rust", "Rust-to-C")),
            "fs_directory_scanner": ("fs.directory-scanner:case:1", "fs-directory-scanner-linux",
                                     "fs-private-linux-directory-scanner", ("C-to-Rust",)),
            "fs_metadata": ("fs.publication-metadata:case:1", "fs-publication-metadata-linux",
                            "fs-private-linux-publication-metadata", ("Rust-to-C",)),
            "core": ("core.init-loopback:case:2", "core-local-self-linux",
                     "core-private-unix-local-self", ("C-to-Rust", "Rust-to-C")),
            "datastore": ("datastore.record-backup:case:1", "datastore-sqlite-backup-linux",
                          "datastore-private-unix-sqlite", ("C-to-Rust", "Rust-to-C")),
            "dht": ("dht.sqlite-temporary-restart:case:1", "dht-sqlite-temporary-linux",
                    "dht-private-linux-sqlite-temporary", ("C-to-Rust", "Rust-to-C")),
            "dht_memory": ("dht.sqlite-memory-restart:case:1", "dht-sqlite-memory-linux",
                           "dht-private-linux-sqlite-memory", ("C-to-Rust", "Rust-to-C")),
            "dht_peer": ("dht.direct-ipv4-peer-restart:case:1", "dht-ipv4-peer-linux",
                         "dht-private-linux-ipv4-peer", ("C-to-Rust", "Rust-to-C")),
            "gns_local": ("gns.local-private-address-lookup:case:1", "gns-local-lookup-linux",
                          "gns-private-unix-local-lookup", ("C-to-Rust", "Rust-to-C")),
            "gns_peer": ("gns.direct-ipv4-public-record-lookup:case:1", "gns-direct-ipv4-dht-linux",
                         "gns-private-ipv4-direct-dht", ("C-to-Rust", "Rust-to-C")),
            "namecache": ("namecache.sqlite-recovery:case:1", "namecache-sqlite-recovery-linux",
                          "namecache-private-unix-sqlite", ("C-to-Rust", "Rust-to-C")),
            "namestore": ("namestore.private-records-recovery:case:1", "namestore-sqlite-recovery-linux",
                          "namestore-private-unix-sqlite", ("C-to-Rust", "Rust-to-C")),
            "nat": ("nat.manual-ipv4-registration:case:1", "nat-manual-ipv4-linux",
                    "nat-private-unix-manual-ipv4", ("C-to-Rust", "Rust-to-C")),
            "nat_ipv6": ("nat.manual-ipv6-registration:case:1", "nat-manual-ipv6-linux",
                         "nat-private-unix-manual-ipv6", ("C-to-Rust", "Rust-to-C")),
            "nat_test_tcp": ("nat-test.direct-reachability:case:tcp", "nat-test-direct-linux",
                             "nat-test-private-linux-ipv4-tcp", ("Rust-to-C",)),
            "nat_test_udp": ("nat-test.direct-reachability:case:udp", "nat-test-direct-linux",
                             "nat-test-private-linux-ipv4-udp", ("Rust-to-C",)),
            "peer_tcp_ipv4": ("tcp.handshake-stream:case:1", "peer-tcp-linux",
                              "tcp-private-linux-ipv4-peer", ("C-to-Rust", "Rust-to-C")),
            "peer_tcp_ipv6": ("tcp.handshake-stream:case:1", "peer-tcp-linux",
                              "tcp-private-linux-ipv6-peer", ("C-to-Rust", "Rust-to-C")),
            "peer_udp_ipv4": ("communicator.udp:case:1", "peer-udp-linux",
                              "udp-private-linux-ipv4-peer", ("C-to-Rust", "Rust-to-C")),
            "peer_udp_ipv6": ("communicator.udp:case:1", "peer-udp-linux",
                              "udp-private-linux-ipv6-peer", ("C-to-Rust", "Rust-to-C")),
            "peerstore": ("peerstore.store-monitor-recovery:case:1", "peerstore-sqlite-recovery-linux",
                          "peerstore-private-unix-sqlite", ("C-to-Rust", "Rust-to-C")),
            "pils": ("pils.key-operations:case:1", "pils-operations-linux",
                     "pils-private-unix-operations", ("C-to-Rust", "Rust-to-C")),
        }
        builds = release_evidence.REVIEWED_BUILDS
        for rejected in (None, "assembly", "gate", "origin-gate", "wrong-slot", "wrong-cache-mode", "wrong-topology",
                         "wrong-address-family", "wrong-peer-transport", "wrong-protocol"):
            with self.subTest(rejected=rejected):
                topology = {"wrong-topology": "dht_peer", "wrong-address-family": "peer_udp_ipv6",
                            "wrong-peer-transport": "peer_udp_ipv6"}
                failing = (topology.get(rejected, "dht_memory"), "pinned", "C-to-Rust")
                if rejected == "wrong-protocol":
                    failing = ("nat_test_udp", "pinned", "Rust-to-C")
                comparisons = self.root / "checkout" / "comparisons"
                reference_root = self.root / "runner-temp"
                checkout = reference_root / "official"
                args = SimpleNamespace(comparisons=comparisons, reference_root=reference_root,
                                       build_logs=comparisons / "builds", output=self.root / str(rejected),
                                       profile=None, statistics_build=reference_root / "statistics-build.json",
                                       statistics_client_build=reference_root / "statistics-client-build.json")
                selected = {"pinned": checkout, "published": None}
                expected_attempts = [(profile, origin, direction) for profile in contracts for origin in selected
                                     for direction in contracts[profile][-1]]
                attempted = []
                staged = {}
                gate_origins = []

                def invoke(argv, *, cwd, env, check, stdout=None):
                    self.assertTrue(check)
                    self.assertNotIn("GNUNET_REFERENCE_SOURCE", env)
                    pinned = "--reference-source" in argv
                    if pinned:
                        self.assertEqual(argv[argv.index("--reference-source") + 1], checkout)
                    origin = "pinned" if pinned else "published"
                    if argv[2] != release_evidence.GATE:
                        self.assertIsNone(stdout)
                        if argv[2].name == "gns_peer_receipt.py":
                            profile, build_profile, comparison = "gns_peer", "gns_local", "gns"
                        elif argv[2].name == "dht_peer_receipt.py":
                            profile, build_profile, comparison = "dht_peer", "dht", "dht"
                        elif argv[2].name in ("peer_tcp_receipt.py", "peer_udp_receipt.py"):
                            build_profile = comparison = argv[2].stem.removesuffix("_receipt")
                            family = argv[argv.index("--family") + 1]
                            profile = f"{comparison}_ipv{family}"
                        elif argv[2].name == "nat_test_receipt.py":
                            protocol = argv[argv.index("--protocol") + 1]
                            profile, build_profile, comparison = f"nat_test_{protocol}", "nat_test", "nat_test"
                        else:
                            profile, = (name for name, build in builds.items() if build.receipt + ".py" == argv[2].name)
                            build_profile = comparison = profile
                        if "--cache-mode" in argv:
                            self.assertEqual(profile, "dht")
                            self.assertEqual(argv[argv.index("--cache-mode") + 1], "memory")
                            profile = "dht_memory"
                        if "--comparison-profile" in argv:
                            self.assertEqual(profile, "nat")
                            self.assertEqual(argv[argv.index("--comparison-profile") + 1], "nat_ipv6")
                            profile = comparison = "nat_ipv6"
                        self.assertEqual(argv[argv.index("--rust-build") + 1],
                                         builds[build_profile].build_path(args.build_logs))
                        if build_profile == "peer_udp":
                            self.assertEqual(builds[build_profile].build_kind, "local-peer-udp-rust-build")
                            self.assertEqual(builds[build_profile].build_path(args.build_logs),
                                             args.build_logs / "peer-udp" / "build-result.json")
                        if len(contracts[profile][-1]) > 1:
                            direction = argv[argv.index("--direction") + 1]
                        else:
                            (direction,) = contracts[profile][-1]
                            self.assertNotIn("--direction", argv)
                        key = profile, origin, direction
                        if profile == "gns_peer" or (profile in {"arm", "arm_activation", "gns_local"}
                                                     and direction == "C-to-Rust"):
                            self.assertEqual(argv[argv.index("--rust-statistics-build") + 1], args.statistics_build)
                        elif profile == "arm_activation":
                            self.assertEqual(argv[argv.index("--rust-statistics-build") + 1], args.statistics_client_build)
                        else:
                            self.assertNotIn("--rust-statistics-build", argv)
                        attempted.append(key)
                        self.assertEqual(argv[argv.index("--run") + 1],
                                         comparisons / comparison / origin / "result.json")
                        self.assertEqual(argv[argv.index("--evidence-root") + 1], self.root)
                        bundle = argv[argv.index("--output") + 1]
                        bundle.mkdir()
                        (bundle / "index.json").write_text("{}")
                        staged[bundle] = key
                        if key == failing and rejected == "assembly":
                            raise subprocess.CalledProcessError(1, argv)
                        return subprocess.CompletedProcess(argv, 0)

                    self.assertEqual(stdout, subprocess.PIPE)
                    self.assertIn("--independent-bundles", argv)
                    self.assertNotIn("--strict", argv)
                    self.assertNotIn(origin, gate_origins)
                    gate_origins.append(origin)
                    origin_attempts = [key for key in expected_attempts if key[1] == origin]
                    self.assertCountEqual([key for key in attempted if key[1] == origin], origin_attempts)
                    bundles = [argv[index + 1] for index, part in enumerate(argv) if part == "--evidence-bundle"]
                    self.assertCountEqual([staged[bundle] for bundle in bundles],
                                          [key for key in origin_attempts if rejected != "assembly" or key != failing])
                    if pinned and rejected == "origin-gate":
                        raise subprocess.CalledProcessError(1, argv)
                    rows = []
                    for bundle in bundles:
                        key = staged[bundle]
                        profile, _, direction = key
                        case, adapter, topology, _ = contracts[profile]
                        fail = key == failing
                        if fail and rejected == "gate":
                            rows.append({"bundle": str(bundle), "error": "bundle rejected"})
                            continue
                        slot = {"adapter": adapter, "case": case, "direction": direction, "profile": topology}
                        if fail and rejected == "wrong-slot":
                            slot["direction"] = "Rust-to-C"
                        if fail and rejected in ("wrong-cache-mode", "wrong-topology"):
                            case, adapter, topology, _ = contracts["dht"]
                            slot.update(case=case, adapter=adapter, profile=topology)
                        if fail and rejected == "wrong-address-family":
                            slot["profile"] = "udp-private-linux-ipv4-peer"
                        if fail and rejected == "wrong-peer-transport":
                            case, adapter, topology, _ = contracts["peer_tcp_ipv6"]
                            slot.update(case=case, adapter=adapter, profile=topology)
                        if fail and rejected == "wrong-protocol":
                            case, adapter, topology, _ = contracts["nat_test_tcp"]
                            slot.update(case=case, adapter=adapter, profile=topology)
                        if not pinned:
                            slot["published_release"] = "version"
                        rows.append({"bundle": str(bundle), "report": {
                            "verified_evidence_slots": [slot], "reference_source_checked": pinned,
                            "integrity_checked_receipts": 1,
                        }})
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows).encode())

                with (patch.dict(os.environ, {"GNUNET_REFERENCE_SOURCE": "/wrong"}),
                      patch.object(release_evidence.subprocess, "run", side_effect=invoke),
                      contextlib.redirect_stderr(io.StringIO())):
                    self.assertEqual(release_evidence.publish_evidence(args, selected), int(rejected is not None))
                self.assertCountEqual(attempted, expected_attempts)
                self.assertCountEqual(gate_origins, selected)
                expected = []
                for profile, (_, adapter, _, directions) in contracts.items():
                    directory = {"peer_tcp_ipv4": "peer-tcp-ipv4", "peer_tcp_ipv6": "peer-tcp-ipv6",
                                 "peer_udp_ipv4": "peer-udp-ipv4", "peer_udp_ipv6": "peer-udp-ipv6",
                                 "nat_test_tcp": "nat-test-tcp", "nat_test_udp": "nat-test-udp"}.get(
                                     profile, adapter.removesuffix("-linux"))
                    expected.extend(
                        args.output / "bundles" / directory / origin / direction
                        for origin in selected for direction in directions
                        if (rejected is None or (profile, origin, direction) != failing)
                        and (rejected != "origin-gate" or origin != "pinned")
                    )
                self.assertCountEqual(collect_bundles(args.output / "bundles"), expected)
                self.assertFalse(list(args.output.glob(".stage-*")))

    def test_missing_statistics_build_preserves_reverse_arm_evidence(self):
        args = SimpleNamespace(
            comparisons=self.root / "comparisons", reference_root=self.root / "reference",
            build_logs=self.root / "builds", output=self.root / "output", profile=["arm"],
            statistics_build=None,
        )

        def invoke(argv, **kwargs):
            if argv[2] != release_evidence.GATE:
                self.assertEqual(argv[argv.index("--direction") + 1], "Rust-to-C")
                bundle = argv[argv.index("--output") + 1]
                bundle.mkdir()
                (bundle / "index.json").write_text("{}")
                return subprocess.CompletedProcess(argv, 0)
            bundle = argv[argv.index("--evidence-bundle") + 1]
            slot = {"adapter": "arm-explicit-lifecycle-linux", "case": "arm.explicit-lifecycle:case:1",
                    "direction": "Rust-to-C", "profile": "arm-private-unix-explicit-lifecycle",
                    "published_release": "version"}
            rows = [{"bundle": str(bundle), "report": {
                "verified_evidence_slots": [slot], "reference_source_checked": False, "integrity_checked_receipts": 1,
            }}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows).encode())

        with (patch.object(release_evidence.subprocess, "run", side_effect=invoke) as process,
              contextlib.redirect_stderr(io.StringIO()) as stderr):
            self.assertEqual(release_evidence.publish_evidence(args, {"published": None}), 1)
        self.assertEqual(process.call_count, 2)
        self.assertEqual(collect_bundles(args.output / "bundles"),
                         [args.output / "bundles" / "arm-explicit-lifecycle" / "published" / "Rust-to-C"])
        self.assertIn("published C-to-Rust: the original native STATISTICS service build receipt is required",
                      stderr.getvalue())

    def test_rust_to_c_peer_publication_cannot_use_the_statistics_client_build(self):
        args = SimpleNamespace(
            comparisons=self.root / "comparisons", reference_root=self.root / "reference",
            build_logs=self.root / "builds", output=self.root / "output", profile=["gns_peer"],
            statistics_build=None, statistics_client_build=self.root / "statistics-client-build.json",
        )
        with (patch.object(release_evidence.subprocess, "run") as process,
              contextlib.redirect_stderr(io.StringIO()) as stderr):
            self.assertEqual(release_evidence.publish_evidence(args, {"published": None}), 1)
        process.assert_not_called()
        self.assertIn("published Rust-to-C: the original native STATISTICS service build receipt is required",
                      stderr.getvalue())
