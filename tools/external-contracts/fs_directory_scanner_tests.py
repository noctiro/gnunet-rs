"""Exercise the frozen FS scanner release adapter with synthetic evidence."""

import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from reference_test_support import configure_reference_imports

configure_reference_imports()

import release as gate
import fs_directory_scanner_evidence as adapter
from statistics_watch_initial import GIT_BUILD, GIT_TAG
from test_daemon_suite import fs_scanner_fixture


def encoded(data):
    return json.dumps(data).encode() + b"\n"


class ScannerControl:
    def __init__(self, root):
        self.root = root
        self.captured = root / "original" / "comparison"
        row = {"status": "passed", "cleanup_errors": [], "extraction_provider": "rust-native"}
        self.run = {"schema": 1, "kind": "official-c-fs-directory-scanner", "status": "passed",
                    "reference_profile": adapter.RUN_PROFILE, "reference_build_kind": GIT_BUILD,
                    "source_revision": "1" * 40, "directions": {adapter.DIRECTION: row}}
        self.run.update(fs_scanner_fixture(self.captured, row, GIT_BUILD))
        self.output = self.captured.rename(root / "comparison")
        self.c = adapter.decode((self.output / "reference-build.json").read_bytes())
        self.probe = adapter.decode((self.output / self.run["c_probe_build"]["path"]).read_bytes())
        self.receipt = {"schema": 1, "reference_revision": adapter.REVISION, "requirement": adapter.CASE,
                        "profile": adapter.PROFILE, "adapter": adapter.ADAPTER, "direction": adapter.DIRECTION,
                        "implementation_inputs": {}, "artifacts": [], "processes": [],
                        "build": {"profile": adapter.PROFILE, "inputs": [], "binaries": []}}
        self.workspace = self.captured.parent / "workspace"
        host = {"system": "Linux", "machine": "x86_64"}
        self.c.update(host=host)
        self.build_c()
        self.build_rust(host)
        self.freeze()
        artifacts = adapter.Artifacts(self.root, self.receipt)
        self.verified = adapter.capture(artifacts, self.run)
        self.receipt["processes"] = adapter.scanner_processes(artifacts, self.verified)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"path": str(name), "sha256": adapter.sha(data)}

    def original(self, name, data, category="inputs"):
        ref = self.write(name, data)
        records = self.receipt["build"][category]
        records[:] = [other for other in records if other["path"] != ref["path"]]
        records.append(ref)
        return ref | {"path": str(self.captured.parent / name)}

    def command(self, directory, name, argv):
        log = self.original(f"{directory}/{name}.log", f"completed {name}\n".encode())
        return {"name": name, "argv": argv, "exit_code": 0, "log": log["path"], "log_sha256": log["sha256"]}

    def build_c(self):
        c, probe = self.c, self.probe
        inputs = self.receipt["implementation_inputs"]
        build = self.captured.parent / "official/build"
        source = self.captured.parent / "official/source"
        prefix = c["prefix"]
        upstream = {"tag": GIT_TAG, "revision": adapter.REVISION, "tracked_sources_clean": True}
        self.run["upstream"] = upstream
        for index, name in enumerate(("tools/reference/build_reference.py", "spec/gnunet/compatibility-policy.json",
                                      adapter.PROBE_SOURCE, adapter.PROBE_BUILDER, adapter.RUNNER), 1):
            inputs[name] = adapter.sha(str(index).encode())
        c.update(upstream=upstream, build=str(build), source=str(source), build_environment={"CC": "clang"},
                 builder_sha256=inputs["tools/reference/build_reference.py"],
                 reference_policy_sha256=inputs["spec/gnunet/compatibility-policy.json"])
        c["commands"] = [
            self.command("official", "meson-setup", ["meson", "setup", str(build), str(source), "--prefix=" + prefix]),
            self.command("official", "meson-build", ["meson", "compile", "-C", str(build), "-j", "1", "gnunetfs"]),
        ]
        c["tool_versions"] = [
            self.command("official", "meson-version", ["meson", "--version"]),
            self.command("official", "compiler-version", ["clang", "--version"]),
        ]
        c["generated_config"] = self.original(f"official/build/{adapter.CONFIG_HEADER}",
                                              f'#define PACKAGE_VERSION "{GIT_TAG.removeprefix("v")}"\n'.encode())
        public = self.original(f"official/build/{adapter.PUBLIC_CONFIG_HEADER}", b"/* public C configuration */\n")
        c[adapter.RUN_PROFILE]["generated_configurations"] = [public]
        probe["inputs"].update({str(self.workspace / name): inputs[name]
                                for name in (adapter.PROBE_SOURCE, adapter.PROBE_BUILDER, adapter.RUNNER)})
        probe["inputs"][public["path"]] = public["sha256"]
        for library in adapter.official_build_libraries(c, probe):
            digest = library["sha256"]
            image = self.output / adapter.DIRECTION / "single-images" / "runtime-images" / digest
            name = str(Path(library["path"]).relative_to(self.captured.parent))
            self.original(name, image.read_bytes())
        compiler = "/usr/bin/clang"
        probe["compiler"] = {"path": compiler}
        libdir = Path(prefix) / "lib"
        libraries = [str(libdir / (family[1] + ".so")) for family in (adapter.FS_LIBRARY, adapter.UTIL_LIBRARY)]
        probe["commands"] = [
            self.command("probe", "compiler-version", [compiler, "--version"]),
            self.command("probe", "compile", [
                compiler, "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
                "-I" + str(Path(public["path"]).parent), "-I" + str(source / "src/include"),
                str(self.workspace / adapter.PROBE_SOURCE), "-Xlinker", "-rpath", "-Xlinker", str(libdir),
                "-Xlinker", "-rpath-link", "-Xlinker", str(libdir), *libraries,
                "-o", self.run["participants"]["c_probe"]["path"],
            ]),
        ]

    def build_rust(self, host):
        build, inputs = self.receipt["build"], self.receipt["implementation_inputs"]
        target = self.captured.parent / "target"
        c_actor, helper = (self.run["participants"][role] for role in ("c_probe", "rust_helper"))
        image = self.output / adapter.DIRECTION / "single-images" / "runtime-images" / helper["sha256"]
        helper.update(self.original(f"target/debug/{adapter.HELPER}", image.read_bytes(), "binaries"))
        build["binaries"].append({"path": f"comparison/c-probe/{adapter.RUN_PROFILE}", "sha256": c_actor["sha256"]})
        owner = f"apps/{adapter.HELPER}"
        lock = self.write("workspace/Cargo.lock", b"synthetic lock\n")
        inputs.update({"Cargo.lock": lock["sha256"], f"{owner}/Cargo.toml": "4" * 64, f"{owner}/src/main.rs": "5" * 64})
        compiler = self.original("rust/rustc.txt", b"host: x86_64-unknown-linux-gnu\nrelease: 1.100.0\ncommit-hash: test\n")
        build["toolchain"] = {"host": host, "rustc": compiler | {"path": "rust/rustc.txt"}}
        argv = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                "--target-dir", str(target), "-p", adapter.HELPER, "--bin", adapter.HELPER]
        build["argv"] = argv
        self.events = [{"reason": "compiler-artifact", "manifest_path": str(self.workspace / owner / "Cargo.toml"),
                        "target": {"name": adapter.HELPER, "kind": ["bin"],
                                   "src_path": str(self.workspace / owner / "src/main.rs")},
                        "profile": {"test": False}, "executable": helper["path"]},
                       {"reason": "build-finished", "success": True}]
        self.rust = {"schema": 1, "kind": adapter.BUILD_KIND, "exit_code": 0, "host": host,
                     "binary": helper, "argv": argv, "source_revision": self.run["source_revision"],
                     "source_inputs": inputs, "compiler": compiler,
                     "lockfile": lock | {"path": str(self.workspace / "Cargo.lock")}}

    def freeze(self):
        c = self.write("comparison/reference-build.json", encoded(self.c))
        self.probe["reference_receipt"]["sha256"] = self.run["reference_receipt_sha256"] = c["sha256"]
        probe = self.write(f"comparison/{self.run['c_probe_build']['path']}", encoded(self.probe))
        self.run["c_probe_build"]["sha256"] = probe["sha256"]
        self.rust["cargo_log"] = self.original("rust/cargo.jsonl", b"".join(map(encoded, self.events)))
        self.receipt["build"]["receipt"] = self.write("rust/build-result.json", encoded(self.rust))
        self.receipt["observation"] = self.write("comparison/result.json", encoded(self.run))
        self.receipt["artifacts"] = [{"path": str(path.relative_to(self.root)), "sha256": adapter.sha(path.read_bytes())}
                                     for path in sorted(self.output.rglob("*"))
                                     if path.is_file() and path.name != "result.json"]


class ScannerAdapterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = ScannerControl(Path(temporary.name).resolve())

    def test_isolated_adapter_preloads_only_the_pinned_support(self):
        control = self.control
        receipt = control.write("receipt.json", encoded(control.receipt))
        support = [
            ("reference.layout", "tools/reference/layout.py"),
            ("reference.linux_image_contract", "tools/reference/linux_image_contract.py"),
            ("reference.daemon_compare.fs_scan_contract", "tools/reference/daemon_compare/fs_scan_contract.py"),
            ("fs_scan_result", "tools/ci/reference/fs_scan_result.py"),
            ("statistics_watch_initial", "tools/external-contracts/statistics_watch_initial.py"),
        ]
        script = "tools/external-contracts/fs_directory_scanner_evidence.py"
        review = {"id": adapter.ADAPTER, "script": script, "sha256": gate.sha(gate.ROOT / script),
                  "review": "synthetic control only",
                  "support": [{"module": name, "path": path, "sha256": gate.sha(gate.ROOT / path)}
                              for name, path in support]}
        argv = [sys.executable, "-I", "-S", "-B", "-", "--receipt", str(control.root / receipt["path"]),
                "--evidence-root", str(control.root)]
        result = subprocess.run(argv, input=gate.adapter_stdin(gate.read_adapter(review)), capture_output=True,
                                check=False, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(adapter.decode(result.stdout), {"receipt_sha256": receipt["sha256"], "semantic_verdict": "pass"})
        review["support"][0]["module"] = "reference.other"
        with self.assertRaisesRegex(ValueError, "invalid or duplicate semantic verifier support module"):
            gate.read_adapter(review)

    def test_receipt_retains_depth_observations_but_only_projects_normal_c_callers(self):
        control = self.control
        receipt = control.receipt
        projection = {row["role"]: row for row in receipt["processes"]}
        self.assertEqual(projection.keys(), set(adapter.ROLES))
        self.assertEqual(control.verified.scans["metadata"].trace["helper"]["exit_code"], -signal.SIGTERM)
        caller = projection["c-scanner-metadata"]
        self.assertEqual((caller["exit_code"], caller["termination"]), (0, "exited"))
        caller["exit_code"] = -signal.SIGTERM
        with self.assertRaisesRegex(ValueError, "differs from the frozen artifact or process closure"):
            adapter.verify(control.root, receipt)
        caller["exit_code"] = 0
        depth = next(ref for ref in receipt["artifacts"] if ref["path"].endswith("/depth-limit-wire.stdout"))
        receipt["artifacts"].remove(depth)
        with self.assertRaisesRegex(ValueError, "differs from the frozen artifact or process closure"):
            adapter.verify(control.root, receipt)
        receipt["artifacts"].append(depth)
        adapter.verify(control.root, receipt)

    def test_valid_hashes_do_not_bind_the_wrong_release_or_probe_source(self):
        control = self.control
        receipt = control.receipt
        with self.assertRaisesRegex(ValueError, "wrong signed package C build"):
            adapter.verify(control.root, receipt | {"schema": 2, "published_reference": {}})
        control.probe["inputs"][str(control.workspace / adapter.PROBE_SOURCE)] = "9" * 64
        control.freeze()
        with self.assertRaisesRegex(ValueError, "wrong probe source or generated header"):
            adapter.verify(control.root, receipt)

    def test_cargo_event_must_describe_the_production_helper(self):
        control = self.control
        control.events[0]["target"]["kind"] = ["example"]
        control.freeze()
        with self.assertRaisesRegex(ValueError, "wrong production Cargo artifact"):
            adapter.verify(control.root, control.receipt)

    def test_official_c_library_cannot_be_relabelled_inside_the_rust_child(self):
        control = self.control
        row = control.run["directions"][adapter.DIRECTION]
        observed = row["process_observations"]["single"]
        trace_file = Path("comparison") / adapter.DIRECTION / observed["path"]
        trace = adapter.decode((control.root / trace_file).read_bytes())
        official = trace["caller"]["images"]["launching_helper"]["mapped_files"][1]
        helper = trace["helper"]["images"]["executed"]
        helper["mapped_files"].append(official | {"mapped_path": "/private/renamed.so"})
        helper["loaded_files"][official["artifact"]["path"]] = official["artifact"]["sha256"]
        observed["sha256"] = control.write(trace_file, encoded(trace))["sha256"]
        control.freeze()
        with self.assertRaisesRegex(ValueError, "Rust helper mapped an official C library"):
            adapter.verify(control.root, control.receipt)
