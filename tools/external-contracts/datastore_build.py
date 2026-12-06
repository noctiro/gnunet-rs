"""Bind DATASTORE participants and loaded C libraries to their native builds."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import shlex
from typing import NamedTuple

from reference.daemon_compare.datastore_contract import (
    RUST_TARGETS as CAPTURE_TARGETS, SERVICE_ROLES, SQLITE_PLUGIN,
)
from reference.layout import CONFIG_HEADER, LIBEXEC, UTIL_LIBRARY
from resolver_forward_hosts import absolute, successful
from statistics_watch_initial import (
    PUBLISHED_BUILD, build_input, check_reference, compiler_host, decode, require,
)


PROFILE = "datastore-private-unix-sqlite"
BUILD_KIND = "local-datastore-sqlite-rust-build"
DATASTORE_LIBRARY = ("src/service/datastore", "libgnunetdatastore")
DATACACHE_LIBRARY = ("src/service/datacache", "libgnunetdatacache")
SQ_LIBRARY = ("src/lib/sq", "libgnunetsq")
STATISTICS_LIBRARY = ("src/service/statistics", "libgnunetstatistics")
SQLITE_TARGET = "src/plugin/datastore/gnunet_plugin_datastore_sqlite"
PLUGIN_DIRECTORY = "lib/gnunet"
C_TARGETS = {
    "c_client": ("datastore", "client", "src/cli/datastore/gnunet-datastore", "bin"),
    "c_service": ("datastore", "service", "src/service/datastore/gnunet-service-datastore", LIBEXEC),
    "c_statistics": (None, "service", "src/service/statistics/gnunet-service-statistics", LIBEXEC),
}
REQUIRED_LIBRARIES = {
    "c_service": {UTIL_LIBRARY[1], SQ_LIBRARY[1], SQLITE_PLUGIN},
    "c_statistics": {UTIL_LIBRARY[1]},
}


class NativeTarget(NamedTuple):
    package: str
    program: str
    manifest: str
    source: str


RUST_TARGETS = {
    role: NativeTarget(program + "-command" if role == "rust_client" else program,
                       program, manifest, str(PurePosixPath(manifest).parent / "src/main.rs"))
    for role, (_, program, manifest) in CAPTURE_TARGETS.items()
}


@dataclass(frozen=True)
class BuildRequirements:
    inputs: tuple[dict, ...]
    binaries: tuple[dict, ...]
    compiler: dict
    argv: list[str]
    host: dict
    generated: dict
    version: str


def staged_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    datastore = reference["datastore"]
    staged = {}
    for rows, families in ((reference["libraries"], (UTIL_LIBRARY, STATISTICS_LIBRARY)),
                           (datastore["libraries"], (DATASTORE_LIBRARY, DATACACHE_LIBRARY, SQ_LIBRARY))):
        locations = {stem: directory for directory, stem in families}
        digests = {stem: set() for stem in locations}
        links = []
        names = set()
        for row in rows:
            path = absolute(row["path"])
            stem, separator, suffix = path.name.partition(".so")
            require(path.parent == prefix / "lib" and stem in locations and separator
                    and (not suffix or re.fullmatch(r"(?:\.\d+)+", suffix))
                    and type(row["symlink"]) is bool and path not in names,
                    "unexpected staged DATASTORE library: " + str(path))
            names.add(path)
            if row["symlink"]:
                links.append((stem, row["sha256"]))
            else:
                staged[str(path)] = {"path": str(build / locations[stem] / path.name),
                                     "sha256": row["sha256"]}
                digests[stem].add(row["sha256"])
        require(all(digests.values()) and all(digest in digests[stem] for stem, digest in links),
                "missing original DATASTORE reference library or unmatched symlink")
    plugin_path = prefix / PLUGIN_DIRECTORY / SQLITE_PLUGIN
    plugins = datastore["plugins"]
    require(len(plugins) == 1 and absolute(plugins[0]["path"]) == plugin_path
            and plugins[0]["symlink"] is False, "wrong staged DATASTORE SQLite plugin")
    staged[str(plugin_path)] = {"path": str(build / PurePosixPath(SQLITE_TARGET).parent / SQLITE_PLUGIN),
                                "sha256": plugins[0]["sha256"]}
    return staged


def check_libraries(mappings, staged, actor):
    official, found = {}, set()
    digests = {ref["sha256"] for ref in staged.values()}
    for row in mappings:
        path, digest = row["mapped_path"], row["artifact"]["sha256"]
        name = absolute(path).name
        if name.startswith("libgnunet") or digest in digests:
            require(actor in C_TARGETS and path in staged and staged[path]["sha256"] == digest
                    and path not in official and (name != SQLITE_PLUGIN or actor == "c_service"),
                    "unbound official C library in DATASTORE actor: " + actor)
            official[path] = staged[path]
            found.add(name if name == SQLITE_PLUGIN else name.partition(".so")[0])
    require(REQUIRED_LIBRARIES.get(actor, set()) <= found,
            "missing official library or SQLite plugin in DATASTORE actor: " + actor)
    return official


def command_refs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong original DATASTORE reference build commands")
    refs = []
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "unsuccessful or unrelated DATASTORE reference build command: " + row["name"])
        refs.append({"path": row["log"], "sha256": row["log_sha256"]})
    return refs


def reference_build(artifacts, receipt, report, reference):
    inputs = receipt["implementation_inputs"]
    version = check_reference(artifacts, receipt, report, reference)
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong reviewed DATASTORE C builder or reference policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    commands, tools = reference["commands"], reference["tool_versions"]
    refs = command_refs(commands, ("meson-setup", "meson-build"), build.parent)
    refs += command_refs(tools, ("meson-version", "compiler-version"), build.parent)
    setup, compile = (row["argv"] for row in commands)
    programs = {PurePosixPath(target[2]).name for target in C_TARGETS.values()}
    programs.add(PurePosixPath(SQLITE_TARGET).name)
    require(setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and (reference["kind"] != PUBLISHED_BUILD or "--wrap-mode=nodownload" in setup[5:])
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and re.fullmatch(r"[1-9][0-9]*", compile[5]) and programs <= set(compile[6:])
            and tools[0]["argv"] == [setup[0], "--version"]
            and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong original DATASTORE reference build targets, source or tools")
    libraries = str(prefix / "lib")
    require(reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libraries,
                                                 "DYLD_LIBRARY_PATH": libraries}, "wrong staged DATASTORE C loader")
    generated = reference["generated_config"]
    config, = reference["datastore"]["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and absolute(config["path"]) == build / "src/service/datastore/datastore.conf",
            "wrong original generated DATASTORE inputs")
    originals = {}
    for actor, (group, role, name, install) in C_TARGETS.items():
        c_binary = (reference[group] if group else reference)["artifacts"][role]
        staged = report["participants"][actor]
        require(staged == {"path": c_binary["path"], "sha256": c_binary["sha256"]}
                and absolute(staged["path"]) == prefix / install / PurePosixPath(name).name
                and absolute(c_binary["built_path"]) == build / name,
                "wrong staged DATASTORE reference executable: " + actor)
        originals[actor] = {"path": c_binary["built_path"], "sha256": c_binary["sha256"]}
    return [*refs, generated, config], originals, generated, version


def check_cargo(raw, actor, target, workspace, inputs):
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1].get("success") is True, "missing successful terminal DATASTORE Cargo build")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    for row in compiled:
        for value in (row["manifest_path"], row["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs,
                        "unbound local input in DATASTORE Cargo build: " + str(path))
    output = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(output) == 1, "DATASTORE Cargo build did not isolate one executable target")
    row, = output
    require(row["executable"] == actor["path"] and row["profile"]["test"] is False
            and row["manifest_path"] == str(workspace / target.manifest)
            and row["target"]["src_path"] == str(workspace / target.source)
            and row["target"]["kind"] == ["bin"] and row["target"]["name"] == target.program,
            "wrong native DATASTORE Cargo output: " + target.program)


def rust_build_refs(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    revision = report["source_revision"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == revision and re.fullmatch(r"[0-9a-f]{40}", revision)
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == report["rust_build"].keys() == RUST_TARGETS.keys(),
            "wrong native DATASTORE Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong native DATASTORE lockfile")
    refs = [rust["compiler"]]
    compiler = absolute(rust["compiler"]["path"])
    require(compiler.name == "rustc-info.txt", "wrong native DATASTORE compiler manifest")
    for role, target in RUST_TARGETS.items():
        actor, record = report["participants"][role], rust["actors"][role]
        directory = absolute(record["argv"][5])
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(directory), "-p", target.package, "--bin", target.program]
                and actor == record["binary"] and absolute(actor["path"]) == directory / "debug" / target.program,
                "wrong native DATASTORE Rust build command or binary: " + role)
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(absolute(log["path"]) == compiler.parent.parent / ("bin-" + target.program + ".jsonl")
                and retained == {"path": target.program + ".cargo.jsonl", "sha256": log["sha256"]},
                "different original and retained DATASTORE Cargo log: " + role)
        check_cargo(artifacts.observed(retained), actor, target, workspace, inputs)
        refs.append(log)
    return refs


def build_requirements(artifacts, receipt, report, reference, rust, direction, mapped):
    require(receipt["direction"] == direction and direction in SERVICE_ROLES, "wrong DATASTORE build direction")
    refs, c_refs, generated, version = reference_build(artifacts, receipt, report, reference)
    refs.extend(rust_build_refs(artifacts, receipt, report, reference, rust))
    refs.extend(mapped)
    client = "c_client" if direction == "C-to-Rust" else "rust_client"
    active = (client, *dict.fromkeys(SERVICE_ROLES[direction].values()))
    binaries = [report["participants"][actor] for actor in active]
    binaries.extend(c_refs[actor] for actor in active if actor in c_refs)
    native = "rust_service" if direction == "C-to-Rust" else "rust_client"
    return BuildRequirements(tuple(refs), tuple(binaries), rust["compiler"], rust["actors"][native]["argv"],
                             rust["host"], generated, version)


def validate_build(artifacts, receipt, requirements):
    build = receipt["build"]
    expected = [build_input(build, ref) for ref in requirements.inputs]
    compiler = build_input(build, requirements.compiler)
    host = compiler_host(artifacts.read(compiler))
    require(build["profile"] == PROFILE and build["argv"] == requirements.argv
            and build["toolchain"] == {"host": requirements.host, "rustc": compiler}
            and host.split("-", 1)[0] == requirements.host["machine"]
            and len(build["inputs"]) == len(expected)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} ==
                {ref["path"]: ref["sha256"] for ref in expected}, "wrong frozen DATASTORE build provenance")
    require(len(build["binaries"]) == len(requirements.binaries), "wrong built DATASTORE actor set")
    for actor in requirements.binaries:
        build_input({"inputs": build["binaries"]}, actor)
    header = artifacts.read(build_input(build, requirements.generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{requirements.version}"'.encode()], "wrong generated DATASTORE C version")
