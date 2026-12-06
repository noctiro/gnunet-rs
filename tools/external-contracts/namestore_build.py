"""Bind NAMESTORE and IDENTITY actors to the official C and isolated Rust builds."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import shlex

from reference.daemon_compare.namestore_contract import RUST_CLI_FEATURES, RUST_TARGETS, SQLITE_PLUGIN
from reference.layout import CONFIG_HEADER, LIBEXEC, UTIL_LIBRARY
from resolver_forward_hosts import absolute, successful
from statistics_watch_initial import PUBLISHED_BUILD, build_input, check_reference, compiler_host, decode, require


PROFILE = "namestore-private-unix-sqlite"
BUILD_KIND = "local-namestore-sqlite-rust-build"
C_TARGETS = {
    "c_client": ("client", "src/cli/namestore/gnunet-namestore", "bin"),
    "c_service": ("service", "src/service/namestore/gnunet-service-namestore", LIBEXEC),
    "c_identity_cli": ("identity-cli", "src/cli/identity/gnunet-identity", "bin"),
    "c_identity_service": ("identity-service", "src/service/identity/gnunet-service-identity", LIBEXEC),
}
SQ_LIBRARY = ("src/lib/sq", "libgnunetsq")
BASE_LIBRARIES = (UTIL_LIBRARY, ("src/service/statistics", "libgnunetstatistics"))
NAMESTORE_LIBRARIES = (
    ("src/service/namestore", "libgnunetnamestore"),
    ("src/service/identity", "libgnunetidentity"),
    ("src/service/namecache", "libgnunetnamecache"),
    ("src/lib/gnsrecord", "libgnunetgnsrecord"),
    SQ_LIBRARY,
)
PLUGINS = {SQLITE_PLUGIN: "src/plugin/namestore",
           "libgnunet_plugin_gnsrecord_dns.so": "src/plugin/gnsrecord"}
SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Build:
    inputs: list
    binaries: list
    compiler: dict
    argv: list
    host: dict
    generated: dict
    version: str


def library_files(reference):
    """Relate actual staged C mappings to regular files in the Meson build."""
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    namestore = reference["namestore"]
    files = {}
    for rows, families in ((reference["libraries"], BASE_LIBRARIES), (namestore["libraries"], NAMESTORE_LIBRARIES)):
        directories = {stem: directory for directory, stem in families}
        built = {stem: set() for stem in directories}
        links, seen = [], set()
        for row in rows:
            path = absolute(row["path"])
            stem, so, suffix = path.name.partition(".so")
            require(path.parent == prefix / "lib" and stem in directories and so
                    and (not suffix or re.fullmatch(r"(?:\.\d+)+", suffix))
                    and type(row["symlink"]) is bool and SHA256.fullmatch(row["sha256"])
                    and path not in seen, "wrong staged NAMESTORE C library")
            seen.add(path)
            digest = row["sha256"]
            if row["symlink"]:
                links.append((stem, digest))
            else:
                built[stem].add(digest)
                files[str(path)] = {"path": str(build / directories[stem] / path.name), "sha256": digest}
        require(all(built.values()) and all(digest in built[stem] for stem, digest in links),
                "missing NAMESTORE C library or unmatched symlink")
    plugins = namestore["plugins"]
    require(len(plugins) == len(PLUGINS) and {absolute(row["path"]).name for row in plugins} == PLUGINS.keys(),
            "wrong staged NAMESTORE C plugin set")
    for row in plugins:
        path = absolute(row["path"])
        require(path.parent == prefix / "lib" / "gnunet" and row["symlink"] is False
                and SHA256.fullmatch(row["sha256"]), "wrong staged NAMESTORE C plugin")
        files[str(path)] = {"path": str(build / PLUGINS[path.name] / path.name), "sha256": row["sha256"]}
    return files


def check_libraries(mappings, staged, actor):
    used = {}
    digests = {ref["sha256"] for ref in staged.values()}
    for row in mappings:
        path, digest = row["mapped_path"], row["artifact"]["sha256"]
        if absolute(path).name.startswith("libgnunet") or digest in digests:
            require(actor in C_TARGETS and path in staged and staged[path]["sha256"] == digest and path not in used,
                    "NAMESTORE actor mapped an unbound official C library: " + actor)
            used[path] = staged[path]
    stems = {PurePosixPath(path).name.split(".so", 1)[0] for path in used}
    needed = {UTIL_LIBRARY[1]} if actor in C_TARGETS else set()
    plugin = SQLITE_PLUGIN.removesuffix(".so")
    if actor == "c_service":
        needed.update((plugin, SQ_LIBRARY[1]))
    require(needed <= stems and (plugin in stems) == (actor == "c_service"),
            "wrong NAMESTORE actor's original C libraries or SQLite plugin: " + actor)
    return used


def command_inputs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong NAMESTORE reference build commands")
    refs = []
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "failed or unrelated NAMESTORE C build command")
        refs.append({"path": row["log"], "sha256": row["log_sha256"]})
    return refs


def reference_build(artifacts, receipt, report, reference):
    version = check_reference(artifacts, receipt, report, reference)
    inputs = receipt["implementation_inputs"]
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    commands, tools = reference["commands"], reference["tool_versions"]
    refs = command_inputs(commands, ("meson-setup", "meson-build"), build.parent)
    refs.extend(command_inputs(tools, ("meson-version", "compiler-version"), build.parent))
    setup, compile = (row["argv"] for row in commands)
    targets = ({PurePosixPath(path).name for _, path, _ in C_TARGETS.values()}
               | {name.removeprefix("lib").removesuffix(".so") for name in PLUGINS})
    library_path = str(prefix / "lib")
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"]
            and setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and (reference["kind"] != PUBLISHED_BUILD or "--wrap-mode=nodownload" in setup[5:])
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and re.fullmatch(r"[1-9][0-9]*", compile[5]) and targets <= set(compile[6:])
            and tools[0]["argv"] == [setup[0], "--version"]
            and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"]
            and reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": library_path,
                                                     "DYLD_LIBRARY_PATH": library_path},
            "wrong NAMESTORE C builder, source, targets or loader")
    generated = reference["generated_config"]
    configs = reference["namestore"]["generated_configurations"]
    config_paths = ("src/service/namestore/namestore.conf", "src/service/identity/identity.conf")
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and [absolute(ref["path"]) for ref in configs] == [build / path for path in config_paths],
            "wrong generated NAMESTORE C configuration")
    originals = {}
    rows = reference["namestore"]["artifacts"]
    require(rows.keys() == {key for key, _, _ in C_TARGETS.values()}, "wrong official NAMESTORE actor set")
    for actor, (key, source, directory) in C_TARGETS.items():
        binary = rows[key]
        staged = report["participants"][actor]
        require(staged == {"path": binary["path"], "sha256": binary["sha256"]}
                and absolute(staged["path"]) == prefix / directory / PurePosixPath(source).name
                and absolute(binary["built_path"]) == build / source, "wrong staged NAMESTORE C actor: " + actor)
        originals[actor] = {"path": binary["built_path"], "sha256": binary["sha256"]}
    return [*refs, generated, *configs], originals, generated, version


def check_cargo(raw, actor, role, workspace, inputs):
    kind, name, manifest = RUST_TARGETS[role]
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1].get("success") is True, "missing successful terminal NAMESTORE Cargo build")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    for row in compiled:
        for value in (row["manifest_path"], row["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local NAMESTORE Cargo input: " + str(path))
    roles = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(roles) == 1, "NAMESTORE Cargo build did not isolate one executable target")
    row, = roles
    feature = RUST_CLI_FEATURES.get(role)
    source = f"src/bin/{name}.rs" if feature else "src/main.rs"
    require(row["executable"] == actor["path"] and row["profile"]["test"] is False
            and row["manifest_path"] == str(workspace / manifest)
            and row["target"]["src_path"] == str((workspace / manifest).parent / source)
            and row["target"]["kind"] == [kind] and row["target"]["name"] == name, "wrong native NAMESTORE Cargo output")
    if feature:
        selected = set(row["features"])
        require("default" not in selected and selected.intersection(RUST_CLI_FEATURES.values()) == {feature},
                "wrong native NAMESTORE Cargo features: " + role)


def rust_build_inputs(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys(), "wrong native NAMESTORE Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    compiler = absolute(rust["compiler"]["path"])
    require(compiler.name == "rustc-info.txt" and rust["lockfile"] == {
        "path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]}, "wrong NAMESTORE compiler or lockfile")
    refs = [rust["compiler"]]
    for role, (kind, name, _) in RUST_TARGETS.items():
        record = rust["actors"][role]
        target = absolute(record["argv"][5])
        participant = report["participants"][role]
        feature = RUST_CLI_FEATURES.get(role)
        package = "gnunet-cli" if feature else name
        options = ["--no-default-features", "--features", feature] if feature else []
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(target), "-p", package, "--" + kind, name, *options]
                and participant == record["binary"] and absolute(participant["path"]) == target / "debug" / name,
                "wrong native NAMESTORE build command or actor: " + role)
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(absolute(log["path"]) == compiler.parent.parent / f"{kind}-{name}.jsonl"
                and retained == {"path": name + ".cargo.jsonl", "sha256": log["sha256"]},
                "different original and retained NAMESTORE Cargo log: " + role)
        check_cargo(artifacts.observed(retained), participant, role, workspace, inputs)
        refs.append(log)
    return refs


def validate_build(artifacts, receipt, expected):
    build = receipt["build"]
    refs = [build_input(build, ref) for ref in expected.inputs]
    compiler = build_input(build, expected.compiler)
    require(build["profile"] == PROFILE and build["argv"] == expected.argv
            and build["toolchain"] == {"host": expected.host, "rustc": compiler}
            and compiler_host(artifacts.read(compiler)).split("-", 1)[0] == expected.host["machine"]
            and len(build["inputs"]) == len(refs)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} == {ref["path"]: ref["sha256"] for ref in refs}
            and len(build["binaries"]) == len(expected.binaries), "wrong frozen NAMESTORE build provenance")
    for actor in expected.binaries:
        build_input({"inputs": build["binaries"]}, actor)
    header = artifacts.read(build_input(build, expected.generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{expected.version}"'.encode()], "wrong generated NAMESTORE C version")
