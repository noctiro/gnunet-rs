#!/usr/bin/env python3
"""Exercise the frozen CORE verifier with synthetic observations only."""

import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import core_self_evidence as core
from reference.daemon_compare.base32 import GNUNET_BASE32, RFC4648_BASE32
from reference.daemon_compare.identity import write_peer_config


PEER_KEY = bytes(range(32))
PEER = base64.b32encode(PEER_KEY).translate(bytes.maketrans(RFC4648_BASE32, GNUNET_BASE32)).rstrip(b"=")
HEX = PEER_KEY.hex().encode("ascii")


class FrozenCore:
    def __init__(self, root, profile):
        self.root = root
        self.runtime = Path("/tmp/gn-core-fixture")
        self.profile = profile
        self.artifacts = core.Artifacts(root, {"observation": {"path": "run/result.json"}, "artifacts": []})
        actors = core.C_TARGETS.keys() | core.RUST_TARGETS.keys() | {"c_client"}
        participants = {actor: {"path": f"/build/{actor}", "sha256": core.sha(actor.encode())} for actor in actors}
        participants["c_client"]["path"] = "/build/capture/" + core.PROBE
        self.report = {"schema": 1, "kind": core.RUN_KIND, "reference_profile": core.RUN_PROFILE, "status": "passed",
                       "participants": participants, "reference_receipt_sha256": "a" * 64,
                       "c_client_build": {"path": core.PROBE_BUILD, "sha256": "b" * 64},
                       "source_revision": "1" * 40,
                       "directions": {name: {"status": "passed"} for name in core.DIRECTIONS},
                       "rust_build": {role: {"path": f"{target[1]}.cargo.jsonl", "sha256": "c" * 64}
                                      for role, target in core.RUST_TARGETS.items()}}
        config_dir = root / "run" / profile.name
        config_dir.mkdir(parents=True)
        path = config_dir / core.CONFIG
        write_peer_config(path, self.runtime, self.runtime / "peer.key", (*core.SERVICES, "transport"),
                          {"statistics": {"DATABASE": self.runtime / "statistics.db"}})
        cfg = {"path": core.CONFIG, "sha256": core.sha(path.read_bytes())}
        self.row = self.report["directions"][profile.name]
        visible = {role: actor for role, actor in profile.actors.items() if role != core.IDENTITY_ROLE}
        self.row.update(owned_runtime=str(self.runtime), owned_runtime_removed=True, cleanup_errors=[], commands=[],
                        checks=[], configuration=cfg, pils_identity=PEER.decode(),
                        linux_image_capture={"status": "matched", "matched": visible,
                                             "unobserved_one_shot": [core.IDENTITY_ROLE]})
        self.staged = {f"/prefix/lib/{stem}.so.1": {"path": f"/build/{family}/{stem}.so.1",
                                                     "sha256": core.sha(stem.encode())}
                       for stem, family in core.LIBRARIES.items()}
        common = ["-c", f"/build/capture/{profile.name}/{core.CONFIG}", "-L", "ERROR"]
        expected = PEER if profile.client == "c_client" else HEX
        self.commands = {}
        for index, (role, actor) in enumerate(profile.actors.items(), 1):
            participant = participants[actor]
            cmd = {"name": role, "argv": [participant["path"]], "pid": 200 + index,
                   "exit_code": 0, "owned_process_group": True, "diagnostic": False,
                   "one_shot": role not in core.SERVICES}
            self.row["commands"].append(cmd)
            self.commands[role] = cmd
            if actor != "rust_client":
                cmd["argv"].extend(common)
                cmd["configuration"] = cfg
            text = b""
            if role in core.SERVICES:
                cmd["stop_signal"] = "SIGTERM"
                self.check(f"{role}-owns-listener", {"pid": cmd["pid"], "uid": 1000})
                self.check(f"{role}-listening")
                self.check(f"{role}-graceful-exit", {"actual": 0, "expected": 0})
                self.check(f"{role}-stopped-on-request")
                self.check(f"{role}-socket-removed")
                if role == "core" and actor == "rust_service":
                    text = b"READY " + HEX + b"\n"
                    self.check("core-initialized-stdout", {"owned_pid": cmd["pid"], "line": text[:-1].decode()})
            elif role == core.IDENTITY_ROLE:
                cmd["argv"].append("-1")
                text = PEER + b"\n"
                self.check("pils-identity-exit", {"actual": 0, "expected": 0})
                self.check("one-canonical-pils-identity")
            else:
                if actor == "rust_client":
                    cmd["argv"].extend(("probe-interop", str(self.runtime / "core.sock")))
                cmd["argv"].extend((expected.decode(), str(self.runtime / "client-gate")))
                text = b"READY " + expected + b"\nSELF " + expected + b"\nSNAPSHOT_END\n"
                self.check("core-client-exit", {"actual": 0, "expected": 0})
                self.check("self-delivery-and-monitor-terminal")
            self.log(index, cmd, "stdout", text)
            self.log(index, cmd, "stderr", b"")
            if role != core.IDENTITY_ROLE:
                libs = core.PROBE_LIBRARIES if actor == "c_client" else (
                    (core.UTIL_LIBRARY[1],) if actor.startswith("c_") else ()
                )
                mappings = [self.mapping(participant["path"], participant["sha256"], index * 10)]
                for number, stem in enumerate(libs, 1):
                    path = f"/prefix/lib/{stem}.so.1"
                    mappings.append(self.mapping(path, self.staged[path]["sha256"], index * 10 + number))
                ready = {"binary": mappings[0]["artifact"], "mapped_files": mappings,
                         "loaded_files": {item["artifact"]["path"]: item["artifact"]["sha256"] for item in mappings[1:]}}
                cmd["ready_images"], cmd["pre_stop_images"] = ready, copy.deepcopy(ready)
        for name in ("transport-not-started", "configuration-unchanged", "peer-key-unchanged"):
            self.check(name)

    def check(self, name, observation=None):
        check = {"name": name, "passed": True}
        if observation is not None:
            check["observation"] = observation
        self.row["checks"].append(check)

    def log(self, index, command, channel, data):
        name = f"{index:02d}-{command['name']}.{channel}"
        (self.root / "run" / self.profile.name / name).write_bytes(data)
        command[channel], command[channel + "_sha256"] = name, core.sha(data)

    @staticmethod
    def mapping(path, sha256, inode):
        return {"mapped_path": path, "artifact": {"path": "runtime-images/" + sha256, "sha256": sha256},
                "device": [1, 0], "inode": inode}

    def verify(self):
        row = core.run_records(self.report, self.profile)
        self.artifacts.by_path = core.retained_records(self.artifacts, self.report, row, self.profile)
        return core.require_runtime(self.artifacts, self.report, row, self.profile, self.staged)[0]


class CoreEvidenceTests(unittest.TestCase):
    def test_both_directions_bind_only_observed_processes(self):
        for profile in core.DIRECTIONS.values():
            with self.subTest(profile=profile.name), tempfile.TemporaryDirectory() as directory:
                fixture = FrozenCore(Path(directory), profile)
                roles = [process["role"] for process in fixture.verify()]
                self.assertEqual(roles, ["statistics", "pils", "core", "core-client"])
                self.assertNotIn(core.IDENTITY_ROLE, roles)
                self.assertTrue(any(name.endswith("pils-identity.stdout") for name in fixture.artifacts.by_path))

    def test_fabricated_success_cannot_replace_snapshot_transcript(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = FrozenCore(Path(directory), core.DIRECTIONS["C-to-Rust"])
            fixture.log(5, fixture.commands["core-client"], "stdout", b"READY " + PEER + b"\nSELF " + PEER + b"\n")
            with self.assertRaisesRegex(ValueError, "empty snapshot terminator"):
                fixture.verify()

    def test_completed_direction_survives_sibling_failure_only(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = FrozenCore(Path(directory), core.DIRECTIONS["C-to-Rust"])
            fixture.report["status"] = "failed"
            fixture.report["directions"]["Rust-to-C"].update(status="failed", failure="probe failed")
            self.assertEqual(len(fixture.verify()), 4)
            with self.assertRaisesRegex(ValueError, "direction or original comparison"):
                core.run_records(fixture.report, core.DIRECTIONS["Rust-to-C"])
            fixture.report["failure"] = "postflight executable binding failed"
            with self.assertRaisesRegex(ValueError, "invalid original CORE comparison"):
                fixture.verify()

    def test_missing_retirement_or_image_mismatch_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = FrozenCore(Path(directory), core.DIRECTIONS["Rust-to-C"])
            command = fixture.commands["core"]
            command["stop_signal"] = "SIGKILL"
            with self.assertRaisesRegex(ValueError, "unclean CORE actor"):
                fixture.verify()
            command["stop_signal"] = "SIGTERM"
            command["pre_stop_images"]["mapped_files"][0]["inode"] += 1
            with self.assertRaisesRegex(ValueError, "mappings changed"):
                fixture.verify()

    def test_rust_actor_cannot_load_c_under_another_basename(self):
        digest = core.sha(b"official")
        item = FrozenCore.mapping("/unexpected/renamed.so", digest, 1)
        with self.assertRaisesRegex(ValueError, "unbound official C library"):
            core.check_libraries([item], {"/prefix/lib/libgnunetutil.so.1": {"sha256": digest}}, "rust_client")

    def test_cargo_requires_isolated_production_target_and_known_inputs(self):
        role = "rust_client"
        kind, program, owner, source = core.RUST_TARGETS[role]
        manifest = f"/build/workspace/{owner}/Cargo.toml"
        main = f"/build/workspace/{owner}/{source}"
        actor = {"path": f"/build/target/{program}"}
        inputs = {"Cargo.lock": "locked", f"{owner}/Cargo.toml": "manifest", f"{owner}/{source}": "main"}
        target = {"reason": "compiler-artifact", "manifest_path": manifest, "executable": actor["path"],
                  "target": {"kind": [kind], "name": program, "src_path": main}, "profile": {"test": False}}
        finish = {"reason": "build-finished", "success": True}

        def encode(*events):
            return b"\n".join(json.dumps(row).encode("utf-8") for row in events)

        self.assertEqual(str(core.check_cargo(encode(target, finish), actor, role, inputs)), "/build/workspace")
        for changed, diagnostic in ((dict(target, executable="/other/binary"), "wrong production executable"),
                                    (dict(target, profile={"test": True}), "wrong production executable"),
                                    (dict(target, manifest_path="/other/Cargo.toml"), "wrong CORE Rust target manifest")):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                core.check_cargo(encode(changed, finish), actor, role, inputs)
        with self.assertRaisesRegex(ValueError, "unbound local input"):
            core.check_cargo(encode(target, finish), actor, role, {"Cargo.lock": ""})
        with self.assertRaisesRegex(ValueError, "terminal CORE Cargo build"):
            core.check_cargo(encode(target, dict(finish, success=False)), actor, role, inputs)

    def test_cargo_build_receipt_binds_source_lockfile_and_runtime_binary(self):
        workspace, target_dir = Path("/workspace"), "/build/target"
        host = {"system": "Linux", "machine": "x86_64"}
        sources = {"Cargo.lock": "locked"}
        arguments = {"source_revision": "1" * 40}
        receipt = {"implementation_inputs": sources}
        rust = {**arguments, "schema": 1, "kind": core.BUILD_KIND, "exit_code": 0, "host": host,
                "source_inputs": sources.copy(), "lockfile": {"path": "/workspace/Cargo.lock", "sha256": "locked"},
                "compiler": {"path": "/build/rustc.txt", "sha256": "rustc"}, "actors": {}}
        run = {**arguments, "participants": {}, "rust_build": {}}
        logs = {}
        for role, (kind, program, owner, source) in core.RUST_TARGETS.items():
            manifest, main = f"{owner}/Cargo.toml", f"{owner}/{source}"
            for path in (manifest, main):
                sources[path] = rust["source_inputs"][path] = "reviewed"
            actor = {"path": f"{target_dir}/debug/{program}", "sha256": f"digest-{role}"}
            event = {"reason": "compiler-artifact", "manifest_path": str(workspace / manifest),
                     "executable": actor["path"], "target": {"kind": [kind], "name": program,
                                                            "src_path": str(workspace / main)},
                     "profile": {"test": False}}
            raw = (json.dumps(event) + '\n{"reason":"build-finished","success":true}\n').encode("utf-8")
            logs[role] = raw
            cargo = {"path": f"/build/{role}.jsonl", "sha256": core.sha(raw)}
            rust["actors"][role] = {"binary": actor.copy(), "cargo_log": cargo, "argv": [
                "cargo", "build", "--locked", "--message-format=json-render-diagnostics", "--target-dir", target_dir,
                "-p", core.RUST_PACKAGES[role], "--" + kind, program,
            ]}
            run["participants"][role] = actor
            run["rust_build"][role] = {"path": role, "sha256": cargo["sha256"]}
        artifacts = SimpleNamespace(observed=lambda ref: logs[ref["path"]])
        reference = {"host": host}
        self.assertEqual(core.rust_build_refs(artifacts, receipt, run, reference, rust)[0], workspace)
        for value, key, replacement, failure in (
            (rust["lockfile"], "sha256", "changed", "Rust lockfile"),
            (rust["source_inputs"], "Cargo.lock", "other", "Rust build provenance"),
            (rust["actors"]["rust_client"]["binary"], "sha256", "changed", "build command or binary"),
            (rust["actors"]["rust_service"]["cargo_log"], "sha256", "substituted", "log differs"),
        ):
            before = value[key]
            with self.subTest(failure=failure), self.assertRaisesRegex(ValueError, failure):
                value[key] = replacement
                core.rust_build_refs(artifacts, receipt, run, reference, rust)
            value[key] = before


if __name__ == "__main__":
    unittest.main()
