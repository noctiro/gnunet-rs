"""Reject NAMESTORE evidence with substituted actors, rows, or SQLite files."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from reference_test_support import configure_reference_imports

configure_reference_imports()

import namestore_evidence as evidence
from namestore_build import check_cargo
from reference.daemon_compare.namestore_contract import EXPIRATION_US, RECORDS, RUST_CLI_FEATURES, SQLITE_PLUGIN, ZONE


class Runtime:
    def __init__(self, root, direction):
        self.root = root
        self.direction = direction
        self.run = root / direction
        self.run.mkdir()
        self.artifacts = evidence.Artifacts(root, {"artifacts": [], "observation": {"path": "result.json"}})
        runtime = Path("/tmp") / (evidence.RUNTIME_PREFIX + direction.lower().replace("-", "_"))
        self.config = self.retain(evidence.CONFIG, evidence.configuration(runtime).encode())
        self.row = {"configuration": self.config, "owned_runtime": str(runtime), "owned_uid": 1234,
                    "status": "passed", "cleanup_errors": [], "owned_runtime_removed": True,
                    "commands": [], "linux_image_capture": evidence.image_coverage(direction)}
        participants = {role: {"path": f"/original/{role}", "sha256": evidence.sha(role.encode())}
                        for role in evidence.C_TARGETS.keys() | evidence.RUST_TARGETS.keys()}
        self.report = {"participants": participants, "directions": {direction: self.row}, "schema": 1,
                       "kind": evidence.RUN_KIND, "reference_profile": "namestore", "status": "failed",
                       "rust_build": dict.fromkeys(evidence.RUST_TARGETS), "source_revision": "f" * 40}
        other = next(name for name in evidence.DIRECTIONS if name != direction)
        self.report["directions"][other] = {"status": "failed"}
        self.checks = {name: {"name": name, "passed": True} for name in evidence.expected_checks()}
        self.row["checks"] = list(self.checks.values())
        witness = {"path": str(evidence.database_file(runtime)), "header": evidence.MAGIC.hex(),
                   "device": [8, 0], "inode": 6051}
        for name in ("configured-database-is-sqlite", "restarted-original-sqlite-database"):
            self.observe(name, witness.copy())
        self.staged = {}
        for library in ("libgnunetutil.so.0", "libgnunetsq.so.0", SQLITE_PLUGIN):
            self.staged["/official/lib/" + library] = {"path": "/build/" + library,
                                                     "sha256": evidence.sha(library.encode())}
        self.logs = {}
        epoch = {}
        services = evidence.service_roles(direction)
        caller, _ = evidence.DIRECTIONS[direction]
        for index, name in enumerate(evidence.ACTORS, start=1):
            pid = index + 100
            serving = name in services
            operation = evidence.OPERATIONS.get(name)
            actor = services[name] if serving else caller + ("_identity_cli" if name == "create-zone" else "_client")
            argv = [participants[actor]["path"], "-c", f"/initial/logs/{direction}/{evidence.CONFIG}", "-L", "ERROR"]
            if operation:
                argv.extend(evidence.arguments(operation))
            command = {"name": name, "argv": argv, "pid": pid, "configuration": self.config, "exit_code": 0,
                       "one_shot": not serving, "owned_process_group": True, "diagnostic": False}
            self.row["commands"].append(command)
            self.logs[name] = command
            self.add_log(command, f"{index:02d}-{name}.stdout", "stdout", self.listing(operation))
            self.add_log(command, f"{index:02d}-{name}.stderr", "stderr", b"")
            if not serving:
                command["timed_out"] = False
                self.observe(name + "-original-services-alive", epoch.copy())
                self.observe(name + "-exit", {"actual": 0, "expected": 0})
                continue
            command["stop_signal"] = "SIGTERM"
            epoch[name.removesuffix("-restarted") + "_pid"] = pid
            self.observe(name + "-owns-listener", {"pid": pid, "uid": self.row["owned_uid"]})
            self.observe(name + "-graceful-exit", {"actual": 0, "expected": 0})
            if name.startswith("namestore"):
                self.observe(name + "-opens-sqlite", witness | {"owned_pid": pid})
            maps = [self.mapping(participants[actor]["path"], participants[actor]["sha256"], index)]
            if actor.startswith("c_"):
                for path, ref in self.staged.items():
                    if actor == "c_service" or "libgnunetutil" in path:
                        maps.append(self.mapping(path, ref["sha256"], 1000 + len(maps)))
            images = {"argv": argv, "binary": maps[0]["artifact"], "mapped_files": maps,
                      "loaded_files": {row["artifact"]["path"]: row["artifact"]["sha256"] for row in maps[1:]}}
            for phase in evidence.CHECKPOINTS:
                command[phase] = images

    @staticmethod
    def listing(operation):
        return "".join(f"{label}.{ZONE}:\n  A {EXPIRATION_US} [r] {RECORDS[label]}\n"
                       for label in (operation.records or ())).encode() if operation else b""

    def retain(self, name, raw):
        (self.run / name).write_bytes(raw)
        ref = {"path": name, "sha256": evidence.sha(raw)}
        self.artifacts.by_path[f"{self.direction}/{name}"] = ref["sha256"]
        return ref

    def add_log(self, command, name, stream, raw):
        ref = self.retain(name, raw)
        command.update({stream: name, stream + "_sha256": ref["sha256"]})

    def mapping(self, path, digest, inode):
        ref = {"path": "runtime-images/" + digest, "sha256": digest}
        self.artifacts.by_path[ref["path"]] = digest
        return {"artifact": ref, "mapped_path": path, "device": [8, 0], "inode": inode}

    def observe(self, name, detail):
        self.checks[name]["observation"] = detail

    def verify(self):
        row = evidence.run_records(self.report, self.direction)
        return evidence.require_runtime(self.artifacts, self.report, row, self.direction, self.staged)


class NamestoreEvidence(unittest.TestCase):
    def test_both_directions_bind_local_identity_and_remote_namestore(self):
        for direction in evidence.DIRECTIONS:
            with self.subTest(direction=direction), TemporaryDirectory() as root:
                run = Runtime(Path(root), direction)
                processes, mapped = run.verify()
                self.assertEqual([process["role"] for process in processes], [name for epoch in evidence.EPOCHS for name in epoch])
                self.assertEqual({process["argv"][0] for process in processes},
                                 {run.report["participants"][actor]["path"] for actor in evidence.service_roles(direction).values()})
                self.assertEqual(any(item["path"].endswith(SQLITE_PLUGIN) for item in mapped), direction == "Rust-to-C")

    def test_rejects_stale_epoch_unrelated_inode_and_public_record(self):
        def old_epoch(run):
            run.observe("list-after-restart-original-services-alive", {"identity_pid": 101, "namestore_pid": 102})

        def wrong_inode(run):
            run.checks["restarted-original-sqlite-database"]["observation"]["inode"] += 1

        def unbound_sqlite(run):
            run.checks["namestore-restarted-opens-sqlite"]["observation"]["owned_pid"] = 102

        def public_record(run):
            command = run.logs["list-after-restart"]
            run.add_log(command, command["stdout"], "stdout", run.listing(evidence.CLIENTS[-1]).replace(b"[r]", b"[pr]"))

        def cross_direction_reuse(run):
            other = next(name for name in evidence.DIRECTIONS if name != run.direction)
            run.report["directions"][other]["owned_runtime"] = run.row["owned_runtime"]

        def wrong_binary(run):
            run.logs["create-zone"]["argv"][0] = run.logs["list-stored"]["argv"][0]

        for direction in evidence.DIRECTIONS:
            failures = ((old_epoch, "wrong service epoch"), (wrong_inode, "different SQLite file"),
                        (unbound_sqlite, "not opened"), (public_record, "different records"),
                        (cross_direction_reuse, "private runtime"), (wrong_binary, "wrong or unclean NAMESTORE command"))
            for test, reason in failures:
                with self.subTest(direction=direction, mutation=test.__name__), TemporaryDirectory() as root:
                    run = Runtime(Path(root), direction)
                    test(run)
                    with self.assertRaisesRegex(ValueError, reason):
                        run.verify()

    def test_cargo_binds_cli_target_source_and_isolated_features(self):
        workspace = Path("/checkout")
        for role, feature in RUST_CLI_FEATURES.items():
            kind, name, manifest = evidence.RUST_TARGETS[role]
            path = str(Path(manifest).parent / "src" / "bin" / f"{name}.rs")
            actor = {"path": f"/target/debug/{name}"}
            row = {"reason": "compiler-artifact", "executable": actor["path"], "profile": {"test": False},
                   "manifest_path": str(workspace / manifest), "features": ["command", "configured-client", feature],
                   "target": {"name": name, "kind": [kind], "src_path": str(workspace / path)}}

            def log(*artifacts):
                return "\n".join(json.dumps(item) for item in (*artifacts, {"reason": "build-finished", "success": True})).encode()

            with self.subTest(role=role):
                check_cargo(log(row), actor, role, workspace, {manifest, path})
                with self.assertRaisesRegex(ValueError, "unbound local NAMESTORE"):
                    check_cargo(log(row), actor, role, workspace, {manifest})
                with self.assertRaisesRegex(ValueError, "wrong native NAMESTORE Cargo output"):
                    check_cargo(log(row), {"path": "/substituted"}, role, workspace, {manifest, path})
                with self.assertRaisesRegex(ValueError, "wrong native NAMESTORE Cargo features"):
                    check_cargo(log(row | {"features": [feature, "default"]}), actor, role, workspace, {manifest, path})

    def test_catalog_uses_only_pinned_support_for_both_directions(self):
        import release
        from reviewed_slot import ReviewedSlot

        for direction in evidence.DIRECTIONS:
            slot = ReviewedSlot.load(evidence.CASE, evidence.PROFILE, evidence.ADAPTER, direction)
            self.assertEqual(set(slot.profile["required_components"]), set(evidence.service_roles(direction)))
            self.assertTrue({source for _, _, source in evidence.RUST_TARGETS.values()} <= slot.implementation_inputs().keys())
            pinned = release.read_adapter(slot.adapter)
            result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "--help"], check=True,
                                    input=release.adapter_stdin(pinned), capture_output=True, timeout=10)
            self.assertIn(b"--receipt", result.stdout)


if __name__ == "__main__":
    unittest.main()
