"""Build provenance shared by private Linux SQLite services with a C API probe."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import shlex

from reference.layout import CONFIG_HEADER, LIBEXEC, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, successful
from statistics_watch_initial import PUBLISHED_BUILD, build_input, check_reference, compiler_host, decode, require


PROBE_BUILD = "c-client/build-result.json"
BASE_LIBRARIES = (UTIL_LIBRARY, ("src/service/statistics", "libgnunetstatistics"))
SQ_LIBRARY = ("src/lib/sq", "libgnunetsq")


@dataclass(frozen=True)
class Build:
    refs: list
    binaries: list
    compiler: dict
    argv: list
    host: dict
    generated: dict
    version: str


@dataclass(frozen=True)
class SqliteServiceBuild:
    service: str
    libraries: tuple[tuple[str, str], ...]
    runtime_libraries: tuple[str, ...]
    probe_libraries: tuple[str, ...]
    rust_targets: dict[str, tuple[str, str, str]]

    @property
    def profile(self):
        return f"{self.service}-private-unix-sqlite"

    @property
    def c_service(self):
        return f"src/service/{self.service}/gnunet-service-{self.service}"

    @property
    def plugin_target(self):
        return f"src/plugin/{self.service}/gnunet_plugin_{self.service}_sqlite"

    @property
    def plugin(self):
        return "lib" + PurePosixPath(self.plugin_target).name + ".so"

    @property
    def probe(self):
        return f"c-client/{self.service}_client"

    @property
    def probe_sources(self):
        return (f"tools/reference/{self.service}_client.c", f"tools/reference/build_{self.service}_client.py",
                "tools/reference/build_api_probe.py")

    def library_files(self, reference):
        """Return real mappings and link names paired with official build files."""
        build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
        result, aliases = {}, {}
        groups = reference["libraries"], reference[self.service]["libraries"]
        for rows, families in zip(groups, (BASE_LIBRARIES, self.libraries), strict=True):
            directories = {stem: directory for directory, stem in families}
            built = {stem: {} for stem in directories}
            links = {}
            for row in rows:
                path = absolute(row["path"])
                stem, so, suffix = path.name.partition(".so")
                require(path.parent == prefix / "lib" and stem in directories and so
                        and (not suffix or re.fullmatch(r"(?:\.\d+)+", suffix))
                        and type(row["symlink"]) is bool and str(path) not in result and str(path) not in links,
                        f"wrong staged {self.service.upper()} library")
                if row["symlink"]:
                    links[str(path)] = stem, row["sha256"]
                else:
                    ref = {"path": str(build / directories[stem] / path.name), "sha256": row["sha256"]}
                    require(row["sha256"] not in built[stem], f"ambiguous native {self.service.upper()} library")
                    result[str(path)] = built[stem][row["sha256"]] = ref
            require(all(built.values()), f"missing native {self.service.upper()} library")
            for alias, (stem, digest) in links.items():
                require(digest in built[stem], f"{self.service.upper()} library link is missing its built file")
                aliases[alias] = built[stem][digest]
        plugin, = reference[self.service]["plugins"]
        path = prefix / "lib/gnunet" / self.plugin
        require(absolute(plugin["path"]) == path and plugin["symlink"] is False, f"wrong {self.service.upper()} SQLite plugin")
        result[str(path)] = {"path": str(build / PurePosixPath(self.plugin_target).parent / self.plugin),
                             "sha256": plugin["sha256"]}
        return result, result | aliases

    def check_libraries(self, mappings, staged, actor):
        used, stems = {}, set()
        c_digests = {ref["sha256"] for ref in staged.values()}
        for row in mappings:
            path, digest = row["mapped_path"], row["artifact"]["sha256"]
            name = absolute(path).name
            if name.startswith("libgnunet") or digest in c_digests:
                require(actor == "c_service" and path in staged and staged[path]["sha256"] == digest,
                        f"{self.service.upper()} service mapped an unbound official C library")
                used[path] = staged[path]
                stems.add(name.split(".so", 1)[0])
        needed = {*self.runtime_libraries, self.plugin.removesuffix(".so")} if actor != "rust_service" else set()
        require(needed <= stems, f"official {self.service.upper()} service did not map the original SQLite plugin and libraries")
        return used

    def command_refs(self, rows, names, directory):
        require(tuple(row["name"] for row in rows) == names, f"wrong {self.service.upper()} build commands")
        refs = []
        for row in rows:
            require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                    f"unsuccessful or unrelated {self.service.upper()} build command")
            refs.append({"path": row["log"], "sha256": row["log_sha256"]})
        return refs

    def reference_build(self, artifacts, receipt, report, reference):
        version = check_reference(artifacts, receipt, report, reference)
        inputs = receipt["implementation_inputs"]
        require(type(reference["schema"]) is int and reference["schema"] == 1
                and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
                and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
                f"wrong reviewed {self.service.upper()} C builder or policy")
        build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
        commands, tools = reference["commands"], reference["tool_versions"]
        refs = self.command_refs(commands, ("meson-setup", "meson-build"), build.parent)
        refs.extend(self.command_refs(tools, ("meson-version", "compiler-version"), build.parent))
        setup, compile = (row["argv"] for row in commands)
        require(setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
                and (reference["kind"] != PUBLISHED_BUILD or "--wrap-mode=nodownload" in setup[5:])
                and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
                and re.fullmatch(r"[1-9][0-9]*", compile[5])
                and {PurePosixPath(path).name for path in (self.c_service, self.plugin_target)} <= set(compile[6:])
                and tools[0]["argv"] == [setup[0], "--version"]
                and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
                f"wrong original official {self.service.upper()} build targets, source or tools")
        lib = str(prefix / "lib")
        require(reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": lib,
                                                     "DYLD_LIBRARY_PATH": lib}, f"wrong original {self.service.upper()} loader")
        generated = reference["generated_config"]
        config, public = reference[self.service]["generated_configurations"]
        require(absolute(generated["path"]) == build / CONFIG_HEADER
                and absolute(config["path"]) == build / f"src/service/{self.service}/{self.service}.conf"
                and absolute(public["path"]) == build / PUBLIC_CONFIG_HEADER, f"wrong generated {self.service.upper()} inputs")
        c_binary = reference[self.service]["artifacts"]["service"]
        staged = report["participants"]["c_service"]
        require(staged == {key: c_binary[key] for key in ("path", "sha256")}
                and absolute(staged["path"]) == prefix / LIBEXEC / PurePosixPath(self.c_service).name
                and absolute(c_binary["built_path"]) == build / self.c_service,
                f"wrong staged official {self.service.upper()} daemon")
        return [*refs, generated, config, public], {"path": c_binary["built_path"], "sha256": c_binary["sha256"]}, generated, public, version

    def check_probe(self, probe, reference, report, workspace, public, aliases, inputs):
        actor = report["participants"]["c_client"]
        actor_path = absolute(actor["path"])
        require(actor_path.parts[-2:] == PurePosixPath(self.probe).parts
                and type(probe["schema"]) is int and probe["schema"] == 1
                and probe["kind"] == f"local-{self.service}-client-build" and probe["status"] == "passed"
                and "failure" not in probe and probe["executable"] == actor
                and probe["reference_receipt"] == {"path": str(absolute(reference["build"]).parent / "build-result.json"),
                                                   "sha256": report["reference_receipt_sha256"]},
                f"wrong original {self.service.upper()} public API build")
        refs = self.command_refs(probe["commands"], ("compiler-version", "compile"), actor_path.parent)
        prefix, source = (absolute(reference[key]) for key in ("prefix", "source"))
        library_dir = prefix / "lib"
        flags = reference["build_environment"]
        compiler = shlex.split(flags.get("CC", "cc"))
        command = [probe["compiler"]["path"], *compiler[1:]]
        require(absolute(command[0]).name == PurePosixPath(compiler[0]).name
                and absolute(probe["compiler"]["file"])
                and re.fullmatch(r"[0-9a-f]{64}", probe["compiler"]["sha256"])
                and probe["commands"][0]["argv"] == [*command, "--version"], f"wrong {self.service.upper()} probe compiler")
        libraries = [str(library_dir / (stem + ".so")) for stem in self.probe_libraries]
        expected_inputs = {str(workspace / name): inputs[name] for name in self.probe_sources}
        expected_inputs[public["path"]] = public["sha256"]
        expected_inputs.update((path, aliases[path]["sha256"]) for path in libraries)
        require(probe["inputs"] == expected_inputs, f"{self.service.upper()} C probe inputs differ from its public API build")
        argv = [*command, *shlex.split(flags.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE",
                "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-I" + str(absolute(public["path"]).parent),
                "-I" + str(source / "src/include"), *shlex.split(flags.get("CPPFLAGS", "")), str(workspace / self.probe_sources[0]),
                *shlex.split(flags.get("LDFLAGS", "")), "-Xlinker", "-rpath", "-Xlinker", str(library_dir),
                "-Xlinker", "-rpath-link", "-Xlinker", str(library_dir), *libraries, "-o", str(actor_path)]
        require(probe["commands"][1]["argv"] == argv, f"wrong actual {self.service.upper()} C probe link command")
        return [*refs, *(aliases[path] for path in libraries)]

    def check_cargo(self, raw, actor, role, workspace, inputs):
        rows = [decode(line) for line in raw.splitlines() if line.strip()]
        require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
                and rows[-1].get("success") is True, f"missing successful terminal {self.service.upper()} Cargo build")
        artifacts = [row for row in rows if row["reason"] == "compiler-artifact"]
        for row in artifacts:
            for value in (row["manifest_path"], row["target"]["src_path"]):
                path = absolute(value)
                if path.is_relative_to(workspace):
                    require(str(path.relative_to(workspace)) in inputs, f"unbound local {self.service.upper()} Cargo input: " + str(path))
        outputs = [row for row in artifacts if row["target"]["kind"] in (["bin"], ["example"])]
        require(len(outputs) == 1, f"{self.service.upper()} Cargo build did not isolate one executable target")
        row, = outputs
        kind, name, manifest = self.rust_targets[role]
        source = PurePosixPath(manifest).parent / (f"examples/{name}.rs" if kind == "example" else "src/main.rs")
        require(row["executable"] == actor["path"] and row["profile"]["test"] is False
                and row["manifest_path"] == str(workspace / manifest)
                and row["target"]["src_path"] == str(workspace / source)
                and row["target"]["kind"] == [kind] and row["target"]["name"] == name,
                f"wrong native {self.service.upper()} Cargo output: " + name)

    def rust_build(self, artifacts, receipt, report, reference, rust):
        inputs = receipt["implementation_inputs"]
        require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == f"local-{self.service}-sqlite-rust-build"
                and successful(rust) and rust["source_inputs"] == inputs
                and rust["source_revision"] == report["source_revision"]
                and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
                and rust["actors"].keys() == report["rust_build"].keys() == self.rust_targets.keys(),
                f"wrong Linux {self.service.upper()} Rust build provenance")
        workspace = absolute(rust["lockfile"]["path"]).parent
        require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
                f"wrong original {self.service.upper()} lockfile")
        refs = [rust["compiler"]]
        compiler = absolute(rust["compiler"]["path"])
        require(compiler.name == "rustc-info.txt", f"wrong native {self.service.upper()} compiler receipt")
        packages = {"rust_client": f"gnunet-{self.service}-client-host",
                    "rust_service": PurePosixPath(self.c_service).name}
        for role, (kind, name, _) in self.rust_targets.items():
            actor, record = report["participants"][role], rust["actors"][role]
            target = absolute(record["argv"][5])
            require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                       "--target-dir", str(target), "-p", packages[role], "--" + kind, name]
                    and actor == record["binary"] and absolute(actor["path"]).is_relative_to(target / "debug"),
                    f"wrong native {self.service.upper()} Rust build command or binary: " + role)
            log, kept = record["cargo_log"], report["rust_build"][role]
            require(absolute(log["path"]) == compiler.parent.parent / f"{kind}-{name}.jsonl"
                    and kept == {"path": name + ".cargo.jsonl", "sha256": log["sha256"]},
                    f"{self.service.upper()} Cargo log differs between build and run: " + role)
            self.check_cargo(artifacts.observed(kept), actor, role, workspace, inputs)
            refs.append(log)
        return workspace, refs

    def validate_build(self, artifacts, receipt, expected):
        build = receipt["build"]
        refs = [build_input(build, ref) for ref in expected.refs]
        compiler = build_input(build, expected.compiler)
        host = compiler_host(artifacts.read(compiler))
        require(build["profile"] == self.profile and build["argv"] == expected.argv
                and build["toolchain"] == {"host": expected.host, "rustc": compiler}
                and host.split("-", 1)[0] == expected.host["machine"]
                and len(build["inputs"]) == len(refs)
                and {ref["path"]: ref["sha256"] for ref in build["inputs"]} ==
                    {ref["path"]: ref["sha256"] for ref in refs}, f"wrong frozen {self.service.upper()} build provenance")
        require(len(build["binaries"]) == len(expected.binaries), f"wrong built {self.service.upper()} actor set")
        for actor in expected.binaries:
            build_input({"inputs": build["binaries"]}, actor)
        header = artifacts.read(build_input(build, expected.generated))
        require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
                == [f'#define PACKAGE_VERSION "{expected.version}"'.encode()], f"wrong official {self.service.upper()} generated version")

    def build_requirements(self, artifacts, receipt, report, reference, rust, actors, native, mapped, aliases):
        c_refs, c_binary, generated, public, version = self.reference_build(artifacts, receipt, report, reference)
        workspace, rust_refs = self.rust_build(artifacts, receipt, report, reference, rust)
        binaries = [report["participants"][actor] for actor in actors]
        refs = [*c_refs, *rust_refs, *mapped]
        if "c_client" in actors:
            probe = decode(artifacts.observed(report["c_client_build"]))
            refs.extend(self.check_probe(probe, reference, report, workspace, public, aliases,
                                         receipt["implementation_inputs"]))
        if "c_service" in actors:
            binaries.append(c_binary)
        # Both the probe and a live C daemon can use the same built library.
        by_path = {}
        for ref in refs:
            require(by_path.setdefault(ref["path"], ref) == ref, f"conflicting {self.service.upper()} build input")
        return Build(list(by_path.values()), binaries, rust["compiler"], rust["actors"][native]["argv"],
                     rust["host"], generated, version)
