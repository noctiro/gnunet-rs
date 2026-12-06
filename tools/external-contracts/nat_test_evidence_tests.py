"""Replay the selected NAT-TEST direction after relocating its retained files."""

import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from reference_test_support import configure_reference_imports

configure_reference_imports()

import nat_test_evidence as nat
from arm_lifecycle_receipt import build_provenance
from reference.build_targets import OPTIONAL_ACTORS, STATISTICS_LIBRARIES, STATISTICS_TARGETS, build_commands
from reference.daemon_compare.nat_test_contract import (
    CLIENT, REGISTRATION, REQUIRED_CHECKS, SECTION, SERVER, SUCCESS_LINE, configuration,
)
from reference.layout import CONFIG_HEADER


class NatTestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.run = self.root / "run"
        self.build = self.root / "official" / "build"
        self.prefix = self.build.parent / "prefix"
        self.source = self.build.parent / "source"
        self.workspace = self.root / "workspace"
        self.logs = self.root / "cargo"
        self.capabilities = OPTIONAL_ACTORS[nat.RUN_PROFILE]
        self.inputs = {
            "Cargo.lock": "1" * 64,
            "tools/reference/build_reference.py": "2" * 64,
            "tools/reference/build_targets.py": "3" * 64,
            "tools/reference/layout.py": "4" * 64,
            "spec/gnunet/compatibility-policy.json": "5" * 64,
        }
        self.upstream = {"revision": nat.REVISION, "tag": "v0.29.1", "tracked_sources_clean": True}
        self.host = {"system": "Linux", "machine": "x86_64"}
        self.reference = self.c_build()
        self.actors = {f"c_{role}": {key: row[key] for key in ("path", "sha256")}
                       for role, row in self.reference[nat.RUN_PROFILE]["artifacts"].items()}
        self.rust = {
            "schema": 1, "kind": nat.BUILD_KIND, "host": self.host, "exit_code": 0,
            "source_inputs": self.inputs, "source_revision": "a" * 40,
            "compiler": self.retain(self.logs / nat.BUILD_DIR / "rustc-info.txt",
                                    b"host: x86_64-unknown-linux-gnu\nrelease: 1.100.1\ncommit-hash: test\n"),
            "lockfile": {"path": str(self.workspace / "Cargo.lock"), "sha256": self.inputs["Cargo.lock"]},
            "actors": {},
        }
        self.native_logs = {role: self.rust_actor(role, target) for role, target in nat.RUST_TARGETS.items()}
        self.build_ref = self.retain(self.logs / nat.BUILD_DIR / "build-result.json", self.rust, relative=self.root)
        reference = self.retain(self.run / "reference-build.json", self.reference)
        self.report = {
            "schema": 1, "kind": nat.RUN_KIND, "status": "blocked", "blockers": [nat.NAT_EXIT_BLOCKER],
            "reference_profile": nat.RUN_PROFILE, "reference_build_kind": nat.GIT_BUILD,
            "reference_receipt_sha256": reference["sha256"], "upstream": self.upstream,
            "network": {"parent_netns": 10, "netns": 20}, "participants": self.actors,
            "source_revision": self.rust["source_revision"], "run_directory": str(self.run),
            "workspace": str(self.workspace), "rust_build": self.native_logs,
            "cases": {name: (self.case(nat.Selection(protocol)) if direction == nat.DIRECTION else
                             {"status": "blocked", "blocker": nat.NAT_EXIT_BLOCKER})
                      for name, (direction, protocol) in nat.NAT_CASES.items()},
        }

    def retain(self, path, data, *, relative=None):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": str(path if relative is None else path.relative_to(relative)), "sha256": nat.sha(raw)}

    def command(self, name, argv):
        ref = self.retain(self.build.parent / (name + ".log"), name.encode())
        return {"name": name, "argv": argv, "exit_code": 0, "log": ref["path"], "log_sha256": ref["sha256"]}

    def c_build(self):
        def libraries(families):
            rows = []
            for directory, stem in families:
                name = stem + ".so.1"
                original = self.retain(self.build / directory / name, b"\x7fELF" + name.encode())
                rows.append({"path": str(self.prefix / "lib" / name), "sha256": original["sha256"], "symlink": False})
            return rows

        artifacts = {}
        for role, target in self.capabilities.executables.items():
            path = self.build / target.build_path
            raw = b"\x7fELF C " + role.encode()
            built = self.retain(path, raw)
            artifacts[role] = {"built_path": built["path"], **self.retain(self.prefix / target.install_dir / path.name, raw)}
        meson = "/usr/bin/meson"
        compile_plan = build_commands(meson, self.build, self.source, self.prefix, 1,
                                      [*STATISTICS_TARGETS.values(), *self.capabilities.executables.values()])
        return {
            "schema": 1, "status": "passed", "source_unchanged": True, "kind": nat.GIT_BUILD, "host": self.host,
            "upstream": self.upstream, "build_environment": {}, "build": str(self.build),
            "prefix": str(self.prefix), "source": str(self.source),
            "builder_sha256": self.inputs["tools/reference/build_reference.py"],
            "build_targets_sha256": self.inputs["tools/reference/build_targets.py"],
            "build_layout_sha256": self.inputs["tools/reference/layout.py"],
            "reference_policy_sha256": self.inputs["spec/gnunet/compatibility-policy.json"],
            "commands": [self.command(name, argv) for name, argv in compile_plan],
            "tool_versions": [self.command("meson-version", [meson, "--version"]),
                              self.command("compiler-version", ["cc", "--version"])],
            "runtime_environment": {"GNUNET_PREFIX": str(self.prefix),
                                    "LD_LIBRARY_PATH": str(self.prefix / "lib"),
                                    "DYLD_LIBRARY_PATH": str(self.prefix / "lib")},
            "generated_config": self.retain(self.build / CONFIG_HEADER, b'#define PACKAGE_VERSION "0.29.1"\n'),
            "libraries": libraries(STATISTICS_LIBRARIES),
            nat.RUN_PROFILE: {"artifacts": artifacts, "libraries": libraries(self.capabilities.libraries),
                              "plugins": [], "generated_configurations": [
                                  self.retain(self.build / name, b"configuration")
                                  for name in self.capabilities.generated_configs]},
        }

    def rust_actor(self, role, target):
        owner = Path(target.owner)
        manifest, source = owner / "Cargo.toml", owner / target.source
        self.inputs[str(manifest)] = "6" * 64
        self.inputs[str(source)] = "7" * 64
        directory = self.root / "actors"
        binary = self.retain(directory / "debug" / target.program, b"\x7fELF Rust " + role.encode())
        self.actors[role] = binary
        rows = (
            {"reason": "compiler-artifact", "manifest_path": str(self.workspace / manifest), "fresh": False,
             "executable": binary["path"], "profile": {"test": False},
             "target": {"kind": ["bin"], "name": target.program, "src_path": str(self.workspace / source)}},
            {"reason": "build-finished", "success": True},
        )
        cargo = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
        self.rust["actors"][role] = {
            "argv": ["cargo", "build", "--locked", "--message-format=json-render-diagnostics", "--target-dir",
                     str(directory), "-p", target.package, "--bin", target.program],
            "binary": binary, "cargo_log": self.retain(self.logs / f"bin-{target.program}.jsonl", cargo),
        }
        return self.retain(self.run / (target.program + ".cargo.jsonl"), cargo, relative=self.run)

    def case(self, selection):
        case_dir = self.run / selection.name
        runtime = Path(f"/tmp/gn-nt-{selection.protocol}")
        config = case_dir / nat.CONFIG
        cfg = self.retain(config, configuration(runtime, 11234), relative=case_dir)
        commands = []
        names = REQUIRED_CHECKS | {CLIENT + "-exit", "owned-runtime-removed"}
        checks = {name: {"name": name, "passed": True} for name in names}
        for index, (name, role) in enumerate(nat.COMMANDS.items(), 1):
            one_shot = name == CLIENT
            actor = self.actors[role]
            argv = [actor["path"], "-c", str(config), "-L", "ERROR"]
            pid = 10 + index
            command = {"name": name, "pid": pid, "argv": argv, "configuration": cfg, "owned_process_group": True,
                       "diagnostic": False, "one_shot": one_shot, "exit_code": 0}
            for channel in ("stdout", "stderr"):
                raw = (SUCCESS_LINE + "\n").encode() if one_shot and channel == "stdout" else b""
                ref = self.retain(case_dir / f"{index:02d}-{name}.{channel}", raw, relative=case_dir)
                command[channel], command[channel + "_sha256"] = ref["path"], ref["sha256"]
            if one_shot:
                argv += ["--section", SECTION, f"--{selection.protocol}"]
                command["timed_out"] = False
            else:
                command["stop_signal"] = "SIGTERM"
                checks[name + "-owns-listener"]["observation"] = {"pid": pid, "uid": 1000}
                mappings = [self.mapping(actor, Path(actor["path"]).read_bytes(), 1)]
                if name == SERVER:
                    for num, (directory, stem) in enumerate((nat.UTIL_LIBRARY, nat.NAT_LIBRARY), 2):
                        library = next(ref for ref in (*self.reference["libraries"],
                                       *self.reference[nat.RUN_PROFILE]["libraries"])
                                       if Path(ref["path"]).name == stem + ".so.1")
                        raw = (self.build / directory / Path(library["path"]).name).read_bytes()
                        mappings.append(self.mapping(library, raw, num))
                command["ready_images"] = {"argv": argv, "binary": mappings[0]["artifact"], "mapped_files": mappings,
                                           "loaded_files": {entry["artifact"]["path"]: entry["artifact"]["sha256"]
                                                            for entry in mappings[1:]}}
                command["pre_stop_images"] = copy.deepcopy(command["ready_images"])
            key = name + ("-exit" if one_shot else "-graceful-exit")
            checks[key]["observation"] = {"actual": 0, "expected": 0}
            commands.append(command)
        return {"status": "passed", "direction": nat.DIRECTION, "protocol": selection.protocol, "commands": commands,
                "target": "127.0.0.1:11234", "configuration": cfg, "cleanup_errors": [], "checks": list(checks.values()),
                "owned_uid": 1000, "owned_runtime": str(runtime)}

    def mapping(self, actor, raw, inode):
        return {"mapped_path": actor["path"], "device": [0, 1], "inode": inode,
                "artifact": self.retain(self.run / "runtime-images" / actor["sha256"], raw, relative=self.run)}

    def receipt(self, selection):
        report = self.retain(self.run / "result.json", self.report, relative=self.root)
        receipt = {"schema": 1, **selection.identity, "reference_revision": nat.REVISION,
                   "implementation_inputs": self.inputs, "observation": report, "artifacts": []}
        artifacts = nat.Artifacts(self.root, receipt)
        row = nat.run_records(self.report, selection)
        artifacts.by_path = nat.retained_records(artifacts, self.report, row, selection)
        processes, build = nat.project(artifacts, receipt, self.report, row, selection, self.reference, self.rust)
        receipt.update(processes=processes, build=build_provenance(self.root, self.build_ref, build),
                       artifacts=[{"path": name, "sha256": digest} for name, digest in artifacts.by_path.items()])
        return receipt

    def test_receipts_replay_after_relocation_without_other_protocol_artifacts(self):
        for protocol in nat.PROTOCOLS:
            with self.subTest(protocol=protocol):
                selection = nat.Selection(protocol)
                receipt = self.receipt(selection)
                self.assertEqual([item["role"] for item in receipt["processes"]], [REGISTRATION, SERVER])
                replay = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
                wanted = [receipt["observation"], receipt["build"]["receipt"], *receipt["artifacts"],
                          *receipt["build"]["inputs"], *receipt["build"]["binaries"]]
                for ref in wanted:
                    target = replay / ref["path"]
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(self.root / ref["path"], target)
                nat.verify(replay, receipt)
                wrong = copy.deepcopy(receipt)
                wrong["direction"] = "C-to-Rust"
                with self.assertRaisesRegex(ValueError, "wrong reviewed NAT-TEST slot"):
                    nat.verify(replay, wrong)

    def test_rejects_replaced_official_image(self):
        selection = nat.Selection("tcp")
        daemon = self.report["cases"][selection.name]["commands"][1]
        daemon["pre_stop_images"]["mapped_files"][0]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "wrong original NAT-TEST daemon epoch"):
            self.receipt(selection)

    def test_rejects_challenge_relabelled_as_the_other_protocol(self):
        selection = nat.Selection("udp")
        self.report["cases"][selection.name]["commands"][2]["argv"][-1] = "--tcp"
        with self.assertRaisesRegex(ValueError, "wrong NAT-TEST command"):
            self.receipt(selection)


if __name__ == "__main__":
    unittest.main()
