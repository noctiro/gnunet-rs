"""Exercise the strict adapter over retained mixed GNS comparison fixtures."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS), str(TOOLS / "ci" / "reference")]

import gns_peer_evidence as gns
import release as gate
from reference.build_targets import PLUGIN_DIR
from test_daemon_suite import gns_peer_fixture


class Capture:
    def __init__(self, root):
        self.root = root
        cases = {case: {"status": "passed", "cleanup_errors": [],
                        "checks": [{"name": name, "passed": True} for name in sorted(gns.peer.GNS_PEER_CHECKS)]}
                 for case in gns.peer.GNS_PEER_CASES}
        participants = gns_peer_fixture(root, cases, attributed=True)
        participants["rust_helper"] = {"path": str(root / "rust-helper"), "sha256": gns.sha(b"rust-helper")}
        self.report = {"kind": gns.peer.RUN_KIND, "schema": 1, "status": "passed", "directions": cases,
                       "network": {"parent_netns": 1, "netns": 2}, "participants": participants,
                       "reference_profile": gns.local.REFERENCE_PROFILE, "source_revision": "2" * 40}
        self.report["reference_receipt_sha256"] = self.retain(root, "reference-build.json", b"reference")["sha256"]
        self.report["rust_build"] = {
            role: self.retain(root, f"{program}.cargo.jsonl", role.encode())
            for role, (_, program, _) in gns.local.RUST_LOG_TARGETS.items()
        }
        for key, name in (("rust_native_build", gns.RUST_BUILD), ("rust_compiler", gns.COMPILER),
                          ("statistics_watch_build", gns.local.STATISTICS_WATCH_BUILD)):
            self.report[key] = self.retain(root, name, key.encode())

        stage = Path("/official/prefix")
        util = self.mapped_library(stage / "lib/libgnunetutil.so.0", 3)
        sqlite = self.mapped_library(stage / PLUGIN_DIR / "libgnunet_plugin_namecache_sqlite.so", 4)

        def staged(lib):
            return {"path": lib["mapped_path"], "sha256": lib["artifact"]["sha256"], "symlink": False}

        self.reference = {"build": "/official/build", "prefix": str(stage), "libraries": [staged(util)],
                          gns.local.REFERENCE_PROFILE: {"libraries": [], "plugins": [staged(sqlite)]}}
        roles = {item["path"]: name for name, item in participants.items()}
        for row in cases.values():
            for command in row["commands"]:
                role = roles[command["argv"][0]]
                if role.startswith("c_"):
                    for image, _ in gns.snapshots(command):
                        files = image["mapped_files"]
                        for lib in (util, sqlite) if role == "c_namecache" else (util,):
                            if lib not in files:
                                files.append(lib)
                                ref = lib["artifact"]
                                image["loaded_files"][ref["path"]] = ref["sha256"]

    @staticmethod
    def retain(root, name, raw):
        (root / name).write_bytes(raw)
        return {"path": name, "sha256": gns.sha(raw)}

    def mapped_library(self, path, inode):
        raw = str(path).encode()
        ref = self.retain(self.root, "runtime-images/" + gns.sha(raw), raw)
        return {"mapped_path": str(path), "device": [0, 1], "inode": inode, "artifact": ref}

    def read(self, direction):
        observation = self.retain(self.root, "result.json", json.dumps(self.report).encode())
        artifacts = gns.Artifacts(self.root, {"observation": observation, "artifacts": []})
        return artifacts, *gns.read_capture(artifacts, observation, direction)

    def runtime(self, direction):
        artifacts, report, row, case = self.read(direction)
        artifacts.by_path = gns.retained_records(artifacts, report, row, case)
        return gns.require_runtime(artifacts, report, row, case, self.reference)


class PeerEvidenceTests(TestCase):
    def test_both_peer_directions_validate_and_preserve_the_expected_miss(self):
        with TemporaryDirectory() as temp:
            capture = Capture(Path(temp))
            for direction, source in gns.peer.GNS_PEER_CASES.items():
                with self.subTest(direction=direction):
                    processes, libraries, actors = capture.runtime(direction.removeprefix("peer-"))
                    self.assertEqual([process["role"] for process in processes], list(gns.peer.daemon_roles(source)))
                    self.assertIn("rust_statistics", actors)
                    self.assertEqual(len(libraries), 2)

    def test_selected_row_survives_an_unrelated_failure_but_not_a_role_swap(self):
        with TemporaryDirectory() as temp:
            capture = Capture(Path(temp))
            capture.report["status"] = "failed"
            capture.report["directions"]["C-to-Rust"] = {"status": "failed", "failure": "unrelated local case"}
            capture.runtime("C-to-Rust")
            capture.report["directions"]["peer-C-to-Rust"]["publisher"] = "rust"
            with self.assertRaisesRegex(ValueError, "wrong publisher or requester"):
                capture.runtime("C-to-Rust")

    def test_refuses_rehashed_import_and_unbound_official_library(self):
        with TemporaryDirectory() as temp:
            capture = Capture(Path(temp))
            case = "peer-Rust-to-C"
            commands = capture.report["directions"][case]["commands"]
            original = next(command for command in commands if command["name"] == "peer-import")
            original["stdin"] = capture.retain(capture.root / case, gns.peer.IMPORT_FILENAME, b"changed")
            with self.assertRaisesRegex(ValueError, "wrong original public/private GNS import"):
                capture.runtime("Rust-to-C")
            original["stdin"] = capture.retain(capture.root / case, gns.peer.IMPORT_FILENAME, gns.peer.import_bytes())
            capture.reference["libraries"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "unbound official library"):
                capture.runtime("Rust-to-C")

    def test_both_reference_origins_are_reviewed_and_adapter_loads_offline(self):
        catalog = json.loads((gate.DATA / gate.REVIEW_CATALOG_NAME).read_bytes())
        case = next(row for row in catalog["cases"] if row["id"] == gns.CASE)
        selected = next(row for row in catalog["profiles"] if row["id"] == gns.PROFILE)
        native = next(row for row in catalog["profiles"] if row["id"] == "gns-private-unix-local-lookup")
        self.assertEqual(selected["implementation_inputs"], native["implementation_inputs"])
        self.assertEqual({(row["direction"], row.get("published_release")) for row in case["evidence_slots"]},
                         {(direction, origin) for direction in gns.local.DIRECTIONS for origin in (None, "0.29.0")})
        adapter = next(row for row in catalog["adapters"] if row["id"] == gns.ADAPTER)
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "--help"],
                                input=gate.adapter_stdin(gate.read_adapter(adapter)), capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
