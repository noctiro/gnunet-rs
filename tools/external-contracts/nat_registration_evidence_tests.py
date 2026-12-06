"""Exercise real NAT receipt checks with relocated, synthetic process artifacts."""

import copy
import json
from pathlib import Path, PurePosixPath
import tempfile
import unittest

from reference_test_support import configure_reference_imports

configure_reference_imports()

import nat_registration_evidence as nat
from test_nat_result import nat_fixture, retain


class NatEvidenceTests(unittest.TestCase):
    comparison = nat.contract.PROFILE

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = self.root / "comparison"
        self.run.mkdir()
        directions = dict((direction, {"status": "passed"}) for direction in nat.contract.DIRECTIONS)
        self.case = nat.REVIEWED_CASES[self.comparison]
        self.report = {"schema": 1, "kind": nat.contract.RUN_KIND, "reference_profile": nat.contract.PROFILE,
                       "reference_build_kind": nat.GIT_BUILD, "status": "passed", "directions": directions,
                       **nat.contract.profile_fields(self.comparison),
                       **nat_fixture(self.run, directions, "pinned", profile=self.comparison)}
        self.reference = json.loads((self.run / "reference-build.json").read_bytes())
        build, prefix, source = PurePosixPath("/original/build"), PurePosixPath("/original/prefix"), "/original/reference"
        self.inputs = {
            "Cargo.lock": "3" * 64, "tools/reference/build_reference.py": "4" * 64,
            "tools/reference/build_targets.py": "5" * 64, "tools/reference/layout.py": "6" * 64,
            "spec/gnunet/compatibility-policy.json": "7" * 64,
        }
        self.host = {"system": "Linux", "machine": "x86_64"}
        meson = "/usr/bin/meson"
        command_plan = nat.build_commands(meson, build, source, prefix, 1,
                                          [*nat.STATISTICS_TARGETS.values(), *nat.C_ACTORS.executables.values()])
        self.reference.update(schema=1, source=source, host=self.host, build_environment={},
                              builder_sha256=self.inputs["tools/reference/build_reference.py"],
                              build_targets_sha256=self.inputs["tools/reference/build_targets.py"],
                              build_layout_sha256=self.inputs["tools/reference/layout.py"],
                              reference_policy_sha256=self.inputs["spec/gnunet/compatibility-policy.json"],
                              runtime_environment={"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": str(prefix / "lib"),
                                                   "DYLD_LIBRARY_PATH": str(prefix / "lib")})
        self.reference["commands"] = [self.command(name, argv) for name, argv in command_plan]
        self.reference["tool_versions"] = [
            self.command("meson-version", [meson, "--version"]),
            self.command("compiler-version", ["cc", "--version"]),
        ]
        self.reference["generated_config"] = self.original(build / nat.CONFIG_HEADER,
                                                            b'#define PACKAGE_VERSION "0.29.1"\n')
        stage = self.reference["nat"]
        stage.update(plugins=[], generated_configurations=[
            self.original(build / config, b"configured") for config in nat.C_ACTORS.generated_configs])
        libraries = self.reference["libraries"]
        libraries[0]["symlink"] = False
        library = libraries[0]
        self.original(build / nat.STATISTICS_LIBRARIES[0][0] / PurePosixPath(library["path"]).name, b"libgnunetutil")
        for records, (directory, stem) in ((libraries, nat.STATISTICS_LIBRARIES[1]),
                                           (stage["libraries"], nat.C_ACTORS.libraries[0])):
            name = stem + ".so.1"
            built = self.original(build / directory / name, name.encode())
            records.append({"path": str(prefix / "lib" / name), "sha256": built["sha256"], "symlink": False})
        cli_library = stage["libraries"][0]
        image = self.write_run("runtime-images/" + cli_library["sha256"],
                               PurePosixPath(cli_library["path"]).name.encode())
        command = directions["C-to-Rust"]["commands"][2]
        for checkpoint in nat.contract.CHECKPOINTS:
            snapshot = command[checkpoint]
            snapshot["mapped_files"].append({"mapped_path": cli_library["path"], "artifact": image,
                                             "inode": 103, "device": [0, 2]})
            snapshot["loaded_files"][image["path"]] = image["sha256"]
        self.report["reference_receipt_sha256"] = self.json("reference-build.json", self.reference)["sha256"]

        self.rust = {"schema": 1, "kind": nat.BUILD_KIND, "exit_code": 0, "host": self.host,
                     "source_inputs": self.inputs, "source_revision": self.report["source_revision"],
                     "compiler": self.original("/original/logs/nat-manual-ipv4/rustc-info.txt",
                                               b"host: x86_64-unknown-linux-gnu\nrelease: 1.100.1\ncommit-hash: r\n"),
                     "lockfile": {"path": "/original/workspace/Cargo.lock", "sha256": self.inputs["Cargo.lock"]},
                     "actors": {}}
        for role, target in nat.RUST_TARGETS.items():
            self.inputs.update({target.owner + "/Cargo.toml": "8" * 64, target.owner + "/" + target.source: "9" * 64})
            binary = self.report["participants"][role]
            log = self.report["rust_build"][role]
            directory = str(PurePosixPath(binary["path"]).parents[1])
            self.rust["actors"][role] = {"binary": binary, "argv": [
                "cargo", "build", "--locked", "--message-format=json-render-diagnostics", "--target-dir", directory,
                "-p", target.package, "--bin", target.program,
            ], "cargo_log": self.original("/original/logs/bin-" + target.program + ".jsonl",
                                         (self.run / log["path"]).read_bytes())}
        self.native = self.relative(self.original("/original/logs/nat-manual-ipv4/build-result.json",
                                                  json.dumps(self.rust).encode()))
        self.observed = self.json("result.json", self.report)
        self.observed["path"] = "comparison/result.json"

    def write_run(self, name, raw):
        return retain(self.run, name, raw)

    def json(self, name, value):
        return self.write_run(name, json.dumps(value).encode())

    def original(self, path, raw):
        relative = PurePosixPath(path).relative_to("/original")
        (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
        saved = retain(self.root, relative.as_posix(), raw)
        return {"path": str(path), "sha256": saved["sha256"]}

    @staticmethod
    def relative(ref):
        return {**ref, "path": PurePosixPath(ref["path"]).relative_to("/original").as_posix()}

    def command(self, name, argv):
        ref = self.original("/original/" + name + ".log", name.encode())
        return {"name": name, "argv": argv, "log": ref["path"], "log_sha256": ref["sha256"], "exit_code": 0}

    def receipt(self, direction):
        receipt = {"schema": 1, "reference_revision": nat.REVISION, "direction": direction,
                   "requirement": self.case.requirement, "profile": self.case.profile, "adapter": self.case.adapter,
                   "implementation_inputs": self.inputs,
                   "observation": self.observed, "artifacts": []}
        artifacts = nat.Artifacts(self.root, receipt)
        artifacts.by_path = nat.retained_records(artifacts, self.report, direction, self.comparison)
        processes, build = nat.project(artifacts, receipt, self.report, self.reference, self.rust)
        compiler = self.relative(build.compiler)
        receipt.update(processes=processes, artifacts=[{"path": path, "sha256": digest}
                       for path, digest in artifacts.by_path.items()],
                       build={"profile": build.profile, "argv": build.argv, "receipt": self.native,
                              "toolchain": {"host": build.host, "rustc": compiler},
                              "inputs": [self.relative(ref) for ref in build.inputs],
                              "binaries": [self.relative(ref) for ref in build.binaries]})
        return receipt

    def test_slots_need_only_selected_runtime_and_do_not_invent_one_shot_images(self):
        for direction in nat.contract.DIRECTIONS:
            with self.subTest(direction=direction):
                receipt = self.receipt(direction)
                self.assertEqual([item["role"] for item in receipt["processes"]],
                                 [nat.contract.SERVICES[0], nat.contract.MONITOR, nat.contract.SERVICES[1]])
                opposite, = nat.contract.DIRECTIONS.keys() - {direction}
                folder = nat.contract.case_directory(opposite, profile=self.comparison)
                self.assertFalse(any(item["path"].startswith(f"comparison/{folder}/")
                                     for item in receipt["artifacts"]))
                other = self.run / folder
                try:
                    other.rename(self.root / "outside")
                    nat.verify(self.root, receipt)
                finally:
                    (self.root / "outside").rename(other)

    def test_rejects_artifact_from_wrong_direction_or_unbound_build(self):
        receipt = self.receipt("C-to-Rust")
        wrong = copy.deepcopy(receipt)
        wrong["direction"] = "Rust-to-C"
        with self.assertRaisesRegex(ValueError, "wrong frozen NAT artifacts"):
            nat.verify(self.root, wrong)
        receipt["build"]["inputs"].pop()
        with self.assertRaisesRegex(ValueError, "build input is absent"):
            nat.verify(self.root, receipt)

    def test_rejects_relabelled_registration_family(self):
        receipt = self.receipt("C-to-Rust")
        (other,) = set(nat.REVIEWED_CASES) - {self.comparison}
        alternate = nat.REVIEWED_CASES[other]
        receipt.update(requirement=alternate.requirement, profile=alternate.profile, adapter=alternate.adapter)
        with self.assertRaisesRegex(ValueError, "wrong NAT comparison profile"):
            nat.project(nat.Artifacts(self.root, receipt), receipt, self.report, self.reference, self.rust)


class NatIpv6EvidenceTests(NatEvidenceTests):
    comparison = nat.contract.IPV6_PROFILE


if __name__ == "__main__":
    unittest.main()
