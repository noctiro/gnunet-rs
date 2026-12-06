"""Check ARM build and library provenance using only frozen fixture files."""

import json
from pathlib import Path, PurePosixPath
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arm_activation_evidence as activation
import arm_lifecycle_build as arm
from statistics_watch_initial import Artifacts, GIT_BUILD, GIT_TAG, PUBLISHED_BUILD, REVISION, sha


class Fixture:
    original = PurePosixPath("/capture")
    host = "x86_64-unknown-linux-gnu"
    compiler = b"release: 1.100.0\ncommit-hash: revision\nhost: x86_64-unknown-linux-gnu\n"

    def __init__(self, root, direction, *, published=False, profile=arm.EXPLICIT):
        self.root = root
        self.profile = profile
        self.receipt = {"schema": 2 if published else 1, "direction": direction,
                        "observation": {"path": "run/result.json"}, "artifacts": [], "implementation_inputs": {}}
        self.artifacts = Artifacts(root, self.receipt)
        self.inputs = self.receipt["implementation_inputs"]
        for name in ("Cargo.lock", "tools/reference/build_reference.py", "spec/gnunet/compatibility-policy.json",
                     "tools/reference/published_source.py"):
            self.inputs[name] = sha(name.encode())
        workspace = self.original / "repo"
        self.lock = {"path": str(workspace / "Cargo.lock"), "sha256": self.inputs["Cargo.lock"]}
        host = {"system": "Linux", "machine": "x86_64"}
        self.report = {"source_revision": "4" * 40, "participants": {}, "rust_build": {}}
        compiler = self.put(self.original / "build/arm/rustc-info.txt", self.compiler)
        self.rust = {"schema": 1, "kind": profile.kind, "exit_code": 0, "host": host,
                     "source_revision": self.report["source_revision"], "source_inputs": self.inputs.copy(),
                     "compiler": compiler, "lockfile": self.lock, "actors": {}}
        target_dir = self.original / "target"
        for role, target in arm.RUST_TARGETS.items():
            binary, raw = self.cargo(workspace, target, target_dir / "debug" / target.program)
            log = self.put(self.original / "build" / ("bin-" + target.program + ".jsonl"), raw)
            report_ref = self.put(self.original / "run" / (target.program + ".cargo.jsonl"), raw)
            self.report["rust_build"][role] = {"path": PurePosixPath(report_ref["path"]).name,
                                               "sha256": report_ref["sha256"]}
            self.artifacts.by_path[self.relative(report_ref)["path"]] = report_ref["sha256"]
            self.report["participants"][role] = binary
            self.rust["actors"][role] = {"binary": binary, "cargo_log": log,
                                        "argv": ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                                 "--target-dir", str(target_dir), "-p", target.package,
                                                 "--bin", target.program]}
        self.watch = None
        if role := profile.statistics_roles.get(direction):
            self.add_watch(workspace, role, arm.WATCH_PROFILES[direction])
        self.rust["source_inputs"] = self.inputs.copy()

        prefix, build = self.original / "prefix", self.original / "c/build"
        upstream = {"tag": GIT_TAG, "revision": REVISION, "tracked_sources_clean": True}
        origin, version, source = GIT_BUILD, GIT_TAG[1:], self.original / "upstream"
        reference = {}
        if published:
            origin, version = PUBLISHED_BUILD, "0.29.0"
            source = build.parent / "source" / ("gnunet-" + version)
            fingerprint = "0" * 40
            upstream = {"version": version, "kind": "signed-gnu-release", "signer_fingerprint": fingerprint}
            records = {}
            for kind, name in (("archive", "gnunet-0.29.0.tar.gz"), ("signature", "gnunet-0.29.0.tar.gz.sig"),
                               ("signing_key", "release-key.asc"), ("verification", "signature.log")):
                content = ("[GNUPG:] VALIDSIG " + "0 " * 9 + fingerprint + "\n").encode()
                records[kind] = self.put(build.parent / "publication" / name, content)
            self.receipt["published_reference"] = {"source": upstream,
                                                   "files": {name: self.relative(ref) for name, ref in records.items()}}
            reference.update(published_inputs=records,
                             published_verifier_sha256=self.inputs["tools/reference/published_source.py"])
        self.report.update(upstream=upstream, reference_build_kind=origin)
        reference.update(kind=origin, schema=1, status="passed", source_unchanged=True, upstream=upstream,
                         builder_sha256=self.inputs["tools/reference/build_reference.py"],
                         reference_policy_sha256=self.inputs["spec/gnunet/compatibility-policy.json"],
                         host=host, source=str(source), prefix=str(prefix), build=str(build), build_environment={},
                         runtime_environment={"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": str(prefix / "lib"),
                                              "DYLD_LIBRARY_PATH": str(prefix / "lib")},
                         generated_config=self.put(build / arm.CONFIG_HEADER,
                                                   f'#define PACKAGE_VERSION "{version}"\n'.encode()),
                         libraries=[], artifacts={}, arm={"artifacts": {}, "libraries": [],
                                                         "generated_configurations": [self.put(build / "src/service/arm/arm.conf", b"[arm]\n")]})
        programs = []
        for actor, (group, role, path, install) in profile.c_targets.items():
            program = PurePosixPath(path).name
            programs.append(program)
            content = b"\x7fELF" + program.encode()
            binary = self.put(prefix / install / program, content)
            self.report["participants"][actor] = binary
            (reference[group] if group else reference)["artifacts"][role] = dict(
                binary, built_path=self.put(build / path, content)["path"])
        for family, stem in (arm.UTIL_LIBRARY, arm.ARM_LIBRARY, arm.STATISTICS_LIBRARY):
            name = stem + ".so.1.0.0"
            raw = b"\x7fELF" + stem.encode()
            record = self.put(prefix / "lib" / name, raw)
            self.put(build / family / name, raw)
            (reference["arm"] if stem == arm.ARM_LIBRARY[1] else reference)["libraries"].append(dict(record, symlink=False))
        reference["commands"] = [self.command(build, "meson-setup", "meson", "setup", str(build), str(source),
                                               "--prefix=" + str(prefix)),
                                 self.command(build, "meson-build", "meson", "compile", "-C", str(build), "-j", "2", *programs)]
        reference["tool_versions"] = [self.command(build, "meson-version", "meson", "--version"),
                                      self.command(build, "compiler-version", "cc", "--version")]
        self.reference = reference

    def put(self, original, raw):
        path = self.root / original.relative_to(self.original)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": str(original), "sha256": sha(raw)}

    def relative(self, ref):
        return dict(ref, path=str(PurePosixPath(ref["path"]).relative_to(self.original)))

    def cargo(self, workspace, target, binary_path):
        manifest, source = (workspace / target.owner / part for part in ("Cargo.toml", target.source))
        for path in (manifest, source):
            name = str(path.relative_to(workspace))
            self.inputs[name] = sha(name.encode())
        binary = self.put(binary_path, b"\x7fELF" + target.program.encode() + b" Rust")
        rows = ({"reason": "compiler-artifact", "manifest_path": str(manifest), "executable": binary["path"],
                 "profile": {"test": False}, "fresh": False,
                 "target": {"kind": ["bin"], "src_path": str(source), "name": target.program}},
                {"reason": "build-finished", "success": True})
        return binary, b"\n".join(json.dumps(row).encode() for row in rows)

    def add_watch(self, workspace, role, watch_profile):
        directory = self.original / "watch" / watch_profile.direction
        target_dir, target = directory.parent / "target", arm.watch_target(watch_profile)
        binary, raw = self.cargo(workspace, target, target_dir / self.host / "debug" / target.program)
        self.report["participants"][role] = binary
        names = ("Cargo.lock", target.owner + "/Cargo.toml", target.owner + "/" + target.source)
        watch = {"schema": arm.WATCH_BUILD_SCHEMA, "kind": arm.WATCH_BUILD_KIND, "exit_code": 0,
                 "host": self.rust["host"], "lockfile": self.lock, "source_inputs": {name: self.inputs[name] for name in names},
                 "argv": ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", target.package,
                          "--bin", target.program, "--target", self.host, "--target-dir", str(target_dir), "--message-format=json"],
                 "binary": binary, "compiler": self.put(directory / "rustc-info.txt", self.compiler),
                 "cargo_log": self.put(directory / "cargo.jsonl", raw), "cargo_stderr": self.put(directory / "cargo.stderr", b"")}
        if watch_profile.feature:
            watch["argv"].extend(("--no-default-features", "--features", watch_profile.feature))
        self.watch = self.relative(self.put(directory / "build-result.json", json.dumps(watch).encode())), watch

    def command(self, build, name, *argv):
        log = self.put(build.parent / (name + ".log"), name.encode())
        return {"name": name, "argv": list(argv), "exit_code": 0, "log": log["path"], "log_sha256": log["sha256"]}

    def requirements(self):
        return arm.build_requirements(self.artifacts, self.receipt, self.report, self.reference, self.rust, self.watch, [],
                                      profile=self.profile)

    def freeze(self):
        required = self.requirements()
        inputs = [self.relative(ref) for ref in required.inputs]
        if required.watch_ref is not None:
            inputs.append(required.watch_ref)
        self.receipt["build"] = {"profile": required.profile, "argv": required.argv, "inputs": inputs,
                                 "binaries": [self.relative(ref) for ref in required.binaries],
                                 "toolchain": {"host": required.host, "rustc": self.relative(required.compiler)}}
        return required


class ArmBuildTests(unittest.TestCase):
    def test_activation_binds_both_statistics_directions_to_the_original_built_tools(self):
        for direction, roles in activation.ACTORS.items():
            for published in (False, True):
                with self.subTest(direction=direction, published=published), tempfile.TemporaryDirectory() as directory:
                    fixture = Fixture(Path(directory), direction, published=published, profile=activation.BUILD)
                    required = fixture.freeze()
                    arm.validate_build(fixture.artifacts, fixture.receipt, required)
                    active = [actor for actor in roles if actor is not None]
                    self.assertEqual(required.binaries[:len(active)],
                                     tuple(fixture.report["participants"][actor] for actor in active))
                    self.assertEqual(activation.statistics_record(fixture.receipt), required.watch_ref)

    def test_binds_active_actors_for_both_directions_and_reference_origins(self):
        for direction, roles in arm.ACTORS.items():
            for published in (False, True):
                with self.subTest(direction=direction, published=published), tempfile.TemporaryDirectory() as directory:
                    fixture = Fixture(Path(directory), direction, published=published)
                    required = fixture.freeze()
                    arm.validate_build(fixture.artifacts, fixture.receipt, required)
                    originals = [ref["path"] for ref in required.binaries]
                    expected = [fixture.report["participants"][actor]["path"] for actor in roles if actor is not None]
                    self.assertEqual(originals[:len(expected)], expected)
                    self.assertEqual(required.watch_ref is not None, direction == "C-to-Rust")

    def test_different_actor_lock_and_reference_paths_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory), "C-to-Rust")
            watcher = fixture.watch[1]
            attempts = ((watcher, "binary", {}, "executable or toolchain"),
                        (watcher, "lockfile", {}, "shared STATISTICS build provenance"),
                        (fixture.reference["arm"]["artifacts"]["service"], "built_path", "/other/service",
                         "wrong staged ARM reference executable"),
                        (fixture.rust["actors"]["rust_helper"], "binary", {}, "Rust build command or binary"))
            for record, key, replacement, error in attempts:
                with self.subTest(key=key, error=error):
                    original, record[key] = record[key], replacement
                    with self.assertRaisesRegex(ValueError, error):
                        fixture.requirements()
                    record[key] = original

    def test_loaded_library_must_match_real_staged_c_library(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory), "Rust-to-C")
            staged = arm.staged_libraries(fixture.reference)
            path = next(path for path in staged if arm.UTIL_LIBRARY[1] in path)
            digest = staged[path]["sha256"]
            row = {"mapped_path": path, "artifact": {"sha256": digest}}
            self.assertEqual(arm.check_libraries([row], staged, "c_service"), {path: staged[path]})
            with self.assertRaisesRegex(ValueError, "missing native GNUnet library"):
                arm.check_libraries([], staged, "c_statistics")
            with self.assertRaisesRegex(ValueError, "unbound official C library"):
                arm.check_libraries([dict(row, mapped_path="/other/renamed.so")], staged, "rust_service")
