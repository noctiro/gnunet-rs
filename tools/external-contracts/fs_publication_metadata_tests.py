"""Verify that the frozen FS metadata adapter binds native build and process evidence."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import release as gate

import fs_publication_metadata_evidence as fs
from reference.build_reference import build_commands
from reference.build_targets import FS_API, STATISTICS_LIBRARIES, STATISTICS_TARGETS
from statistics_watch_initial import GIT_BUILD, GIT_TAG


def encoded(value):
    return json.dumps(value).encode() + b"\n"


class FrozenPublication:
    def __init__(self, root):
        self.root = root
        self.comparison = root / "original" / "comparison"
        self.workspace = root / "original" / "workspace"
        self.host = {"system": "Linux", "machine": "x86_64"}
        self.revision = "1" * 40
        self.sources = {name: fs.sha(name.encode()) for name in (
            "Cargo.lock", "tools/reference/build_reference.py", "spec/gnunet/compatibility-policy.json", *fs.PROBE_INPUTS)}
        self.build = {"profile": fs.PROFILE, "inputs": [], "binaries": []}
        self.receipt = {"schema": 1, "reference_revision": fs.REVISION, "requirement": fs.CASE, "profile": fs.PROFILE,
                        "direction": fs.DIRECTION, "adapter": fs.ADAPTER, "implementation_inputs": self.sources,
                        "build": self.build}
        self.reference, self.probe = self.build_c()
        self.rust, self.logs = self.build_rust()
        self.actors = {role: build["binary"] for role, build in self.rust["actors"].items()}
        self.actors["c_reader"] = self.probe["executable"]
        self.runtime = Path("/tmp/gn-fs-control")
        self.run_dir = root / "comparison" / fs.DIRECTION
        self.run_dir.mkdir()
        self.row = self.observe()
        self.report = {"schema": 1, "kind": fs.RESULT_KIND, "status": "passed", "reference_profile": fs.RUN_PROFILE,
                       "reference_build_kind": GIT_BUILD, "source_revision": self.revision,
                       "upstream": self.reference["upstream"], "participants": self.actors, "rust_build": self.logs,
                       "directions": {fs.DIRECTION: self.row}}
        self.freeze()
        artifacts = fs.Artifacts(root, self.receipt)
        self.receipt["processes"] = fs.processes(artifacts, self.report, self.row,
                                                 fs.check_build(artifacts, self.receipt, self.report))

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"path": str(path.relative_to(self.root)), "sha256": fs.sha(data)}

    def original(self, name, data, *, category="inputs"):
        ref = self.write(name, data)
        self.build[category].append(ref)
        return ref | {"path": str(self.root / "original" / name)}

    def command(self, directory, name, argv):
        log = self.original(f"{directory}/{name}.log", f"completed {name}\n".encode())
        return {"name": name, "argv": argv, "exit_code": 0, "log": log["path"], "log_sha256": log["sha256"]}

    def build_c(self):
        base = self.root / "original"
        build, source, prefix = (base / name for name in ("c/build", "c/source", "prefix"))
        private = self.original(f"c/build/{fs.CONFIG_HEADER}",
                                f'#define PACKAGE_VERSION "{GIT_TAG.removeprefix("v")}"\n'.encode())
        public = self.original(f"c/build/{fs.PUBLIC_CONFIG_HEADER}", b"/* generated C API header */\n")
        libraries, profile = [], []
        aliases = {}
        for families, rows in ((STATISTICS_LIBRARIES, libraries), (FS_API.libraries, profile)):
            for directory, stem in families:
                link = str(prefix / "lib" / (stem + ".so"))
                data = stem.encode()
                lib = self.original(f"c/build/{directory}/{stem}.so.0.1.0", data)
                rows.extend(({"path": link, "sha256": lib["sha256"], "symlink": True},
                             {"path": link + ".0.1.0", "sha256": lib["sha256"], "symlink": False}))
                aliases[stem] = link, lib["sha256"]
        self.c_by_stem = {Path(row["path"]).name.split(".so")[0]: row
                          for row in libraries + profile if not row["symlink"]}
        cc = "/usr/bin/cc"
        meson = build_commands("meson", build, source, prefix, 1, STATISTICS_TARGETS.values(),
                               compile_targets=FS_API.compile_targets)
        reference = {"schema": 1, "kind": GIT_BUILD, "status": "passed", "host": self.host, "source_unchanged": True,
                     "upstream": {"tag": GIT_TAG, "revision": fs.REVISION, "tracked_sources_clean": True},
                     "build": str(build), "source": str(source), "prefix": str(prefix), "generated_config": private,
                     "builder_sha256": self.sources["tools/reference/build_reference.py"],
                     "reference_policy_sha256": self.sources["spec/gnunet/compatibility-policy.json"],
                     "commands": [self.command("c", name, argv) for name, argv in meson], "build_environment": {},
                     "tool_versions": [self.command("c", "meson-version", ["meson", "--version"]),
                                       self.command("c", "compiler-version", ["cc", "--version"])],
                     "libraries": libraries, fs.RUN_PROFILE: {"libraries": profile, "generated_configurations": [public]}}
        reader = self.original("comparison/" + fs.C_EXECUTABLE, b"native C reader", category="binaries")
        linked = [aliases[stem] for _, stem in fs.REFERENCE_LIBRARIES]
        probe = {"schema": 1, "kind": "local-fs-metadata-reader-build", "status": "passed", "executable": reader,
                 "compiler": {"path": cc}, "inputs": dict(linked) | {public["path"]: public["sha256"]}
                 | {str(self.workspace / name): self.sources[name] for name in fs.PROBE_INPUTS}, "commands": [
                     self.command("comparison/c-reader", "compiler-version", [cc, "--version"]),
                     self.command("comparison/c-reader", "compile", [
                         cc, "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
                         "-I" + str(Path(public["path"]).parent), "-I" + str(source / "src/include"),
                         str(self.workspace / fs.PROBE_SOURCE), "-Xlinker", "-rpath", "-Xlinker", str(prefix / "lib"),
                         "-Xlinker", "-rpath-link", "-Xlinker", str(prefix / "lib"),
                         *(path for path, _ in linked), "-o", reader["path"]])],
                 }
        return reference, probe

    def build_rust(self):
        target = self.root / "original" / "target"
        compiler = self.original("rust/rustc-info.txt", b"host: x86_64-unknown-linux-gnu\nrelease: 1.100.0\ncommit-hash: test\n")
        self.build["toolchain"] = {"host": self.host, "rustc": compiler | {"path": "rust/rustc-info.txt"}}
        actors, logs = {}, {}
        for role, (name, manifest) in fs.RUST_TARGETS.items():
            package = Path(manifest).parent.name
            source = str(Path(manifest).with_name("src") / (f"bin/{name}.rs" if package == "gnunet-cli" else "main.rs"))
            self.sources.update({manifest: fs.sha(manifest.encode()), source: fs.sha(source.encode())})
            binary = self.original(f"target/debug/{name}", name.encode(), category="binaries")
            raw = encoded({"reason": "compiler-artifact", "executable": binary["path"],
                           "manifest_path": str(self.workspace / manifest), "profile": {"test": False},
                           "target": {"kind": ["bin"], "name": name, "src_path": str(self.workspace / source)}})
            raw += encoded({"reason": "build-finished", "success": True})
            note = f"rust-build/{name}.jsonl"
            retained = self.write("comparison/" + note, raw)
            logs[role] = retained | {"path": note}
            log = self.original(f"rust/{name}.jsonl", raw)
            argv = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics", "--target-dir", str(target),
                    "-p", package, "--bin", name, *fs.cargo_feature_args(role)]
            actors[role] = {"argv": argv, "binary": binary, "cargo_log": log}
        self.build["argv"] = actors["rust_publish"]["argv"]
        return {"schema": 1, "kind": fs.BUILD_KIND, "exit_code": 0, "host": self.host, "source_inputs": self.sources,
                "source_revision": self.revision, "compiler": compiler, "actors": actors,
                "lockfile": {"path": str(self.workspace / "Cargo.lock"), "sha256": self.sources["Cargo.lock"]}}, logs

    def observe(self):
        # Use the runner's actual configuration writer and fixture arguments.
        sys.path.insert(0, str(gate.ROOT / "tools/reference"))
        from fs_metadata import write_config

        runtime = self.root / "private-runtime"
        runtime.mkdir()
        config = self.run_dir / fs.CONFIGURATION
        write_config(config, runtime)
        config.write_text(config.read_text().replace(str(runtime), str(self.runtime)))
        cfg = {"path": config.name, "sha256": fs.sha(config.read_bytes())}
        config_path = self.comparison / fs.DIRECTION / config.name
        pids = {role: 12000 + i for i, role in enumerate(fs.ROLES)}
        row = {"status": "passed", "owned_runtime": str(self.runtime), "configuration": cfg, "cleanup_errors": [],
               "commands": [], "checks": [{"name": "configuration-unchanged", "passed": True}],
               "connections": {}, "ublocks": {}}

        def saved(name, data):
            ref = self.write(self.run_dir.relative_to(self.root) / name, data)
            return ref | {"path": name}

        def passed(name, observation=None):
            entry = {"name": name, "passed": True}
            if observation is not None:
                entry["observation"] = observation
            row["checks"].append(entry)

        key = "1" * 58
        for i, (role, pid) in enumerate(pids.items(), 1):
            service = role in fs.SERVICE_ROLES
            actor = fs.SERVICE_ROLES[role] if service else fs.CONNECTION_ROLES[role][0]
            binary = self.actors[actor]
            sources = [(binary["path"], (self.root / Path(binary["path"]).relative_to(self.root / "original")).read_bytes())]
            if actor == "c_reader":
                for stem in ("libgnunetfs", "libgnunetdatastore", "libgnunetutil", "libgnunetstatistics"):
                    sources.append((self.c_by_stem[stem]["path"], stem.encode()))
            files = [{"mapped_path": path, "device": [1, 2], "inode": 10 + j,
                      "artifact": saved("runtime-images/" + fs.sha(data), data)} for j, (path, data) in enumerate(sources)]
            image = {"binary": files[0]["artifact"], "mapped_files": files,
                     "loaded_files": {item["artifact"]["path"]: item["artifact"]["sha256"] for item in files[1:]}}
            args, stdout = (), b""
            command = {"name": role, "pid": pid, "exit_code": 0, "configuration": cfg, "owned_process_group": True,
                       "diagnostic": False, "one_shot": not service}
            if service:
                command.update(ready_images=image, pre_stop_images=image, stop_signal="SIGTERM")
                passed(role + "-owns-listener", {"pid": pid, "uid": 1001})
                for check in ("listening", "graceful-exit", "stopped-on-request", "socket-removed", "bound-executable"):
                    passed(f"{role}-{check}")
                if role == "datastore":
                    stdout = b"READY datastore sqlite\n"
                    passed("datastore-initialized-stdout", {"owned_pid": pid, "line": stdout.decode().strip()})
            else:
                peer = fs.CONNECTION_ROLES[role][1]
                socket = {"fd": 3, "inode": 12345, "path": str(self.runtime / (peer + ".sock")),
                          "peer": {"pid": pids[peer], "uid": 1001, "gid": 1001}}
                row["connections"][role] = {"client_pid": pid, "socket": socket, "images_before": image, "images_after": image}
                passed(role + "-exit")
                passed(role + "-bound-executable-and-connection")
                if role == "create-ego":
                    args = "-C", fs.EGO
                elif role == "show-public-ego":
                    args, stdout = ("-d", "-e", fs.EGO), f"{fs.EGO} - {key} - EdDSA\n".encode()
                elif role == "publish-uri":
                    args = fs.publisher_arguments()
                else:
                    kind = role.removeprefix("read-")
                    filename = kind + ".ublock"
                    args, stdout = fs.reader_arguments(kind, key, config_path.parent / filename), fs.reader_stdout(kind)
                    row["ublocks"][kind] = saved(filename, kind.encode() * 70)
                    passed(kind + "-authenticated-c-metadata")
            command["argv"] = [binary["path"], "-c", str(config_path), "-L", "ERROR", *args]
            for channel, data in (("stdout", stdout), ("stderr", b"")):
                ref = saved(f"{i:02d}-{role}.{channel}", data)
                command.update({channel: ref["path"], channel + "_sha256": ref["sha256"]})
            row["commands"].append(command)
        return row

    def freeze(self):
        reference = self.write("comparison/reference-build.json", encoded(self.reference))
        self.report["reference_receipt_sha256"] = reference["sha256"]
        self.probe["reference_receipt"] = {"path": str(self.root / "original/c/build-result.json"),
                                          "sha256": reference["sha256"]}
        probe = self.write(f"comparison/{fs.C_PROBE}", encoded(self.probe))
        self.report["c_reader_build"] = probe | {"path": fs.C_PROBE}
        self.build["receipt"] = self.write("rust/build-result.json", encoded(self.rust))
        self.receipt["observation"] = self.write("comparison/result.json", encoded(self.report))
        # Build files are retained separately; the adapter must account for the
        # exact run inventory independently of the test's directory listing.
        excluded = {self.receipt["observation"]["path"], *(ref["path"] for ref in self.build["inputs"] + self.build["binaries"])}
        self.receipt["artifacts"] = [{"path": name, "sha256": fs.sha(path.read_bytes())}
                                     for path in sorted((self.root / "comparison").rglob("*")) if path.is_file()
                                     and (name := str(path.relative_to(self.root))) not in excluded]


class PublicationEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = FrozenPublication(Path(temporary.name).resolve())

    def test_native_profile_accepts_implicit_datastore_and_official_transitive_library_in_isolation(self):
        case = self.control
        receipt = case.write("receipt.json", encoded(case.receipt))
        script = "tools/external-contracts/fs_publication_metadata_evidence.py"
        modules = [
            ("reference.layout", "tools/reference/layout.py"),
            ("reference.daemon_compare.fs_metadata_contract", "tools/reference/daemon_compare/fs_metadata_contract.py"),
            ("statistics_watch_initial", "tools/external-contracts/statistics_watch_initial.py"),
            ("resolver_forward_hosts", "tools/external-contracts/resolver_forward_hosts.py"),
        ]
        review = {"id": fs.ADAPTER, "script": script, "sha256": gate.sha(gate.ROOT / script), "review": "synthetic control",
                  "support": [{"module": name, "path": path, "sha256": gate.sha(gate.ROOT / path)} for name, path in modules]}
        argv = [sys.executable, "-I", "-S", "-B", "-", "--receipt", str(case.root / receipt["path"]),
                "--evidence-root", str(case.root)]
        run = subprocess.run(argv, input=gate.adapter_stdin(gate.read_adapter(review)), capture_output=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        self.assertEqual(fs.decode(run.stdout), {"receipt_sha256": receipt["sha256"], "semantic_verdict": "pass"})

    def test_retained_reader_may_not_substitute_an_ambient_gnunet_dependency(self):
        case = self.control
        connection = case.row["connections"]["read-sks"]
        image = connection["images_before"]
        image["mapped_files"][-1]["mapped_path"] = "/usr/lib/libgnunetstatistics.so.0"
        case.freeze()
        with self.assertRaisesRegex(ValueError, "incorrect C/Rust FS library binding: read-sks"):
            fs.verify(case.root, case.receipt)

    def test_socket_peer_must_be_the_owned_datastore(self):
        case = self.control
        identity = case.row["commands"][0]["pid"]
        case.row["connections"]["read-ksk"]["socket"]["peer"]["pid"] = identity
        case.freeze()
        with self.assertRaisesRegex(ValueError, "socket does not identify the owned"):
            fs.verify(case.root, case.receipt)


if __name__ == "__main__":
    unittest.main()
