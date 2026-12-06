#!/usr/bin/env python3
"""Synthetic controls for strict ARM lifecycle evidence; no daemons are run."""

import copy
from pathlib import Path
import struct
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS), str(TOOLS / "reference")]

import arm_lifecycle_evidence as arm
import release as gate
from arm_daemons import write_config
from reference.statistics_storage_probe import PERSISTENCE_UID, VALUE
from statistics_watch_initial import Artifacts, sha


class FrozenArm:
    def __init__(self, root, direction):
        self.root, self.direction = root, direction
        self.receipt = {"observation": {"path": "run/result.json"}, "artifacts": []}
        roles = {role for group in arm.ACTORS.values() for role in group if role}
        actors = {role: {"path": f"/build/{role}", "sha256": sha(role.encode())} for role in roles}
        client, manager, child, helper = arm.ACTORS[direction]
        self.config = Path(f"/original/run/{direction}/arm.conf")
        self.runtime = Path("/tmp/gn-arm-fixture")
        service = actors[child]["path"]
        config_file = root / "config"
        write_config(config_file, self.runtime, service, actors[helper]["path"] if helper else None)
        config = self.local("arm.conf", config_file.read_bytes().replace(bytes(config_file), bytes(self.config)))
        reference = self.retain("reference-build.json", b"{}")
        logs = {role: self.retain(target.program + ".cargo.jsonl", role.encode())
                for role, target in arm.RUST_TARGETS.items()}
        manager_roles = dict.fromkeys(arm.MANAGERS, manager)
        child_roles = {epoch.name: child for epoch in arm.CHILDREN}
        self.checks = {name: {"name": name, "passed": True} for name in arm.ARM_CHECKS}
        self.row = {"status": "passed", "commands": [], "children": [], "statistics": {}, "cleanup_errors": [],
                    "owned_uid": 1000, "owned_runtime": str(self.runtime), "owned_runtime_removed": True,
                    "configuration": config, "linux_image_capture": {
                        "status": "matched", "matched": manager_roles | child_roles,
                        "unobserved_one_shot": list(arm.CLIENTS), "failures": [],
                    }}
        self.report = {"schema": 1, "kind": arm.RUN_KIND, "reference_profile": arm.RUN_PROFILE, "status": "failed",
                       "participants": actors, "reference_receipt_sha256": reference["sha256"],
                       "source_revision": "1" * 40, "rust_build": logs,
                       "directions": dict.fromkeys(arm.ACTORS, {"status": "failed"}) | {direction: self.row}}
        self.utility = "/installed/lib/libgnunetutil.so.0"
        self.utilities = {self.utility: {"path": "/build/meson/src/lib/util/libgnunetutil.so.0",
                                         "sha256": sha(b"C util library")}}

        def epoch(role, argv):
            ref = self.image(role.encode())
            mappings = [{"device": [0, 17], "inode": 151, "mapped_path": actors[role]["path"], "artifact": ref}]
            deps = {}
            if role.startswith("c_"):
                utility = self.image(b"C util library")
                mappings.append({"device": [0, 17], "inode": 152, "mapped_path": self.utility, "artifact": utility})
                deps[utility["path"]] = utility["sha256"]
            snapshot = {"binary": ref, "mapped_files": mappings, "loaded_files": deps, "argv": argv[:]}
            return {"ready_images": snapshot, "pre_stop_images": copy.deepcopy(snapshot)}

        parent_pids = {}
        for index, plan in enumerate(arm.COMMANDS, start=1):
            name, options, status = plan
            role = client if options else manager
            argv = [actors[role]["path"], "-c", str(self.config), "-L", "ERROR"]
            command = {"name": name, "pid": 200 + index, "argv": argv, "configuration": config,
                       "exit_code": 0, "owned_process_group": True, "diagnostic": False, "one_shot": bool(options)}
            stdout = b""
            if options:
                argv.extend(("-q", "-T", "5s", *options))
                command["timed_out"] = False
                self.observe(name + "-exit", {"actual": 0, "expected": 0})
                if status:
                    stdout = f"statistics (binary='{service}', status={status.decode()})\n".encode()
                    self.observe(name + "-status", stdout.decode())
            else:
                command.update(epoch(role, argv))
                parent_pids[name] = command["pid"]
                self.observe(name + "-listening", {"pid": command["pid"], "uid": 1000})
                self.observe(name.removesuffix("-arm") + "-shutdown-arm-exit", {"code": arm.CLD_EXITED, "status": 0})
            for stream, contents in (("stdout", stdout), ("stderr", b"")):
                ref = self.local(f"{index:02d}-{name}.{stream}", contents)
                command.update({stream: ref["path"], stream + "_sha256": ref["sha256"]})
            self.row["commands"].append(command)

        for index, item in enumerate(arm.CHILDREN):
            peer = {"pid": 305 + index, "uid": 1000}
            parent = parent_pids[item.manager]
            self.row["children"].append({"start": item.name, **peer, "parent": parent, "retired_by": item.retirement,
                                         "executable": service, "configuration": config,
                                         **epoch(child, [service, "-c", str(self.config)])})
            self.observe(item.name + "-managed-child", {**peer, "ppid": parent})
            self.observe(item.name + "-managed-executable", {"pid": peer["pid"], "device": [0, 17], "inode": 151})
            value = arm.frame(VALUE, struct.pack("!IQ", PERSISTENCE_UID, arm.COUNTER[1]) + arm.names(arm.COUNTER))
            transcript = [
                {"sent": arm.frame(arm.GET, arm.names(arm.COUNTER)).hex(), "received": [value.hex(), arm.frame(arm.END).hex()]},
                {"sent": arm.frame(arm.DISCONNECT).hex(), "received": [arm.frame(arm.CONFIRM).hex()]},
            ]
            if item.readback == "initial":
                transcript.insert(0, {"sent": arm.update(arm.COUNTER, arm.PERSISTENT).hex(), "received": []})
            self.row["statistics"][item.readback] = {"peer": peer, "exchanges": transcript}
        self.row["checks"] = list(self.checks.values())
        self.artifacts = Artifacts(root, self.receipt)

    def observe(self, name, observation):
        self.checks[name] = {"name": name, "passed": True, "observation": observation}

    def retain(self, name, raw):
        path = self.root / "run" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        ref = {"path": name, "sha256": sha(raw)}
        if not path.exists():
            path.write_bytes(raw)
            self.receipt["artifacts"].append({**ref, "path": "run/" + name})
        return ref

    def local(self, name, raw):
        return {**self.retain(f"{self.direction}/{name}", raw), "path": name}

    def image(self, raw):
        return self.retain(f"runtime-images/{sha(raw)}", raw)

    def verify(self):
        row = arm.run_records(self.report, self.direction)
        return arm.require_runtime(self.artifacts, self.report, row, self.direction, self.utilities)


class LifecycleEvidence(unittest.TestCase):
    def test_statistics_provenance_is_required_only_for_the_native_child(self):
        record = {"path": "watch/C-to-Rust/build-result.json", "sha256": "0" * 64}
        other = {"path": "watch/Rust-to-C/build-result.json", "sha256": "1" * 64}
        self.assertEqual(arm.statistics_record({"direction": "C-to-Rust", "build": {"inputs": [record]}}), record)
        self.assertIsNone(arm.statistics_record({"direction": "Rust-to-C", "build": {"inputs": []}}))
        for direction, inputs in (("C-to-Rust", [other]), ("C-to-Rust", [record, record]), ("Rust-to-C", [record])):
            with self.subTest(direction=direction, inputs=inputs), self.assertRaisesRegex(ValueError, "native STATISTICS"):
                arm.statistics_record({"direction": direction, "build": {"inputs": inputs}})

    def test_both_directions_require_frozen_child_mappings_but_project_only_observed_exit_codes(self):
        _, raw = gate.pinned_bytes(gate.DATA, {"path": gate.REVIEW_CATALOG_NAME, "sha256": gate.REVIEW_CATALOG_SHA256})
        profile = gate.indexed(gate.decode_json(raw)["profiles"], "reviewed profile")[arm.PROFILE]
        for direction in arm.ACTORS:
            with self.subTest(direction=direction), tempfile.TemporaryDirectory() as temporary:
                case = FrozenArm(Path(temporary), direction)
                processes, libraries = case.verify()
                self.assertCountEqual((item["role"] for item in processes), profile["required_components"])
                self.assertEqual(libraries, list(case.utilities.values()) if direction == "Rust-to-C" else [])
                retained = arm.retained_records(case.artifacts, case.report, case.row, direction)
                self.assertEqual(retained, case.artifacts.by_path)
                child = case.row["children"][0]["ready_images"]["binary"]
                del case.artifacts.by_path["run/" + child["path"]]
                with self.assertRaisesRegex(ValueError, "mapped file missing"):
                    case.verify()

    def test_rejects_forged_lifecycle_or_readback_and_missing_capture(self):
        for label, change, failure in (
            ("capture", lambda case: case.row["linux_image_capture"].update(status="incomplete"), "live capture"),
            ("cleanup", lambda case: case.row.update(owned_runtime_removed=False), "cleanup"),
            ("stop mode", lambda case: case.row["commands"][0].update(stop_signal="SIGTERM"), "unclean"),
            ("parent", lambda case: case.row["children"][1].update(parent=9), "child lifecycle"),
            ("retirement", lambda case: case.row["children"][1].update(retired_by="stop"), "child lifecycle"),
            ("exit code", lambda case: case.row["children"][1].update(exit_code=0), "child lifecycle"),
            ("executable identity", lambda case: case.checks["initial-start-managed-executable"]["observation"].update(inode=1),
             "managed-executable"),
            ("readback peer", lambda case: case.row["statistics"]["restarted"]["peer"].update(uid=2000), "uncorrelated"),
            ("readback value", lambda case: case.row["statistics"]["restarted"]["exchanges"][0]["received"].__setitem__(0, "00"),
             "readback value"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                case = FrozenArm(Path(temporary), "C-to-Rust")
                change(case)
                with self.assertRaisesRegex(ValueError, failure):
                    case.verify()


if __name__ == "__main__":
    unittest.main()
