"""Exercise binding a reviewed direct peer slot to its original native actors."""

from copy import deepcopy
import json
from pathlib import PurePosixPath
import subprocess
import sys
import unittest

from reference_test_support import configure_reference_imports

configure_reference_imports()

import direct_peer_evidence as peer
import release as gate


def original_result(transport):
    official = peer.OPTIONAL_ACTORS[transport.profile]
    participants = {actor: {"path": f"/test/{actor}", "sha256": f"{index:064x}"}
                    for index, actor in enumerate((*peer.c_targets(official), *peer.RUST_TARGETS, peer.PROBE_ROLE), start=1)}
    return {"schema": 1, "kind": transport.comparison_kind, "reference_profile": transport.profile, "status": "passed",
            "source_revision": "a" * 40, "participants": participants, "network": {"parent_netns": 1, "netns": 2},
            "rust_build": dict.fromkeys(peer.RUST_TARGETS), "cases": {
                name: {"family": family, "dialer": dialer, "status": "passed",
                       "peers": {side: {"peer": name + side} for side in ("c", "rust")}}
                for name, (family, dialer) in peer.CASES.items()
            }}


class DirectPeerEvidenceTests(unittest.TestCase):
    def test_transport_adapters_start_with_only_pinned_support(self):
        catalog = json.loads((gate.DATA / gate.REVIEW_CATALOG_NAME).read_bytes())
        adapters = {row["id"]: row for row in catalog["adapters"]}
        for transport in (peer.Transport.TCP, peer.Transport.UDP):
            with self.subTest(transport=transport):
                adapter = adapters[f"peer-{transport}-linux"]
                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "--help"],
                                        input=gate.adapter_stdin(gate.read_adapter(adapter)),
                                        capture_output=True, check=False, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"--receipt", result.stdout)

    def test_family_and_direction_have_distinct_reviewed_slots(self):
        for transport in peer.REQUIREMENTS:
            report = original_result(transport)
            for family in (4, 6):
                for direction, dialer in peer.DIALERS.items():
                    with self.subTest(transport=transport, family=family, direction=direction):
                        selection = peer.Selection(transport, family, direction)
                        identity = {**selection.identity, "schema": 1, "reference_revision": peer.REVISION}
                        self.assertEqual(selection, peer.Selection.from_receipt(identity, transport))
                        for other in peer.REQUIREMENTS:
                            if other == transport:
                                continue
                            with self.assertRaisesRegex(ValueError, "wrong reviewed direct peer slot"):
                                peer.Selection.from_receipt(identity, other)
                        self.assertIs(peer.run_records(report, selection), report["cases"][selection.name])
                        changed = deepcopy(report)
                        changed["cases"][selection.name]["dialer"] = "rust" if dialer == "c" else "c"
                        with self.assertRaisesRegex(ValueError, "topology"):
                            peer.run_records(changed, selection)

    def test_reference_process_and_namespace_cannot_be_substituted(self):
        for transport in peer.REQUIREMENTS:
            selection = peer.Selection(transport, 6, "Rust-to-C")
            for change in (
                lambda r: r["participants"].update(c_communicator=r["participants"]["c_transport"]),
                lambda r: r["network"].update(netns=r["network"]["parent_netns"]),
            ):
                report = original_result(transport)
                change(report)
                with self.assertRaisesRegex(ValueError, f"private {transport.upper()} peer run"):
                    peer.run_records(report, selection)

    def test_shared_peer_identity_cannot_be_credited_to_both_families(self):
        report = original_result(peer.Transport.TCP)
        report["cases"]["ipv6-c-dials"]["peers"]["c"] = report["cases"]["ipv4-c-dials"]["peers"]["c"]
        with self.assertRaisesRegex(ValueError, "identity reused"):
            peer.run_records(report, peer.Selection(peer.Transport.TCP, 4, "C-to-Rust"))

    def test_probe_requires_the_reviewed_source_and_actual_link_command(self):
        workspace = PurePosixPath("/work/gnunet-rs")
        path = "/run/c-core-peer-client/core-peer-client"
        reference = {"build": "/ref/build", "prefix": "/installed", "source": "/official", "build_environment": {}}
        report = {"participants": {peer.PROBE_ROLE: {"path": path, "sha256": "a" * 64}},
                  "reference_receipt_sha256": "b" * 64}
        public = {"path": "/ref/build/src/include/gnunet_config.h", "sha256": "c" * 64}
        implementation = {name: "d" * 64 for name in peer.PROBE_SOURCES}
        libraries = {f"/installed/lib/{stem}.so": f"{index:064x}"
                     for index, stem in enumerate(peer.PROBE_LIBRARIES, start=1)}
        mapped = [{"path": f"/ref/build/{stem}.so.0", "sha256": digest}
                  for stem, digest in zip(peer.PROBE_LIBRARIES, libraries.values())]
        probe = {"schema": 1, "kind": "local-core-peer-client-build", "status": "passed",
                 "executable": deepcopy(report["participants"][peer.PROBE_ROLE]),
                 "reference_receipt": {"path": "/ref/build-result.json", "sha256": "b" * 64},
                 "compiler": {"path": "/usr/bin/cc"},
                 "inputs": {str(workspace / name): value for name, value in implementation.items()}
                           | {public["path"]: public["sha256"]} | libraries,
                 "commands": [
                     {"name": "compiler-version", "exit_code": 0, "log": "/run/c-core-peer-client/compiler-version.log",
                      "log_sha256": "e" * 64, "argv": ["/usr/bin/cc", "--version"]},
                     {"name": "compile", "exit_code": 0, "log": "/run/c-core-peer-client/compile.log",
                      "log_sha256": "f" * 64,
                      "argv": ["/usr/bin/cc", "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE", "-Wall", "-Wextra",
                               "-Werror", "-I/ref/build/src/include", "-I/official/src/include",
                               str(workspace / peer.PROBE_SOURCES[0]), "-Xlinker", "-rpath", "-Xlinker", "/installed/lib",
                               "-Xlinker", "-rpath-link", "-Xlinker", "/installed/lib", *libraries, "-o", path]},
                 ]}
        args = (workspace, public, implementation, libraries, mapped)
        self.assertEqual(2, len(peer.check_probe(report, reference, probe, *args)))
        for mutate in (
            lambda probe: probe["inputs"].update({str(workspace / peer.PROBE_SOURCES[0]): "x" * 64}),
            lambda probe: probe["commands"][1]["argv"].remove("-Werror"),
        ):
            wrong = deepcopy(probe)
            mutate(wrong)
            with self.assertRaisesRegex(ValueError, "probe link"):
                peer.check_probe(report, reference, wrong, *args)


if __name__ == "__main__":
    unittest.main()
