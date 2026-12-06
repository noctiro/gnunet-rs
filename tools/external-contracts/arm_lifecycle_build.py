"""Bind frozen ARM actors and loaded libraries to their original native builds."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import shlex
from typing import NamedTuple

from reference.daemon_compare.arm_contract import ACTORS
from reference.layout import CONFIG_HEADER, LIBEXEC, UTIL_LIBRARY
from resolver_forward_hosts import absolute, successful
from statistics_watch_initial import (
    BUILD_KIND as WATCH_BUILD_KIND, BUILD_SCHEMA as WATCH_BUILD_SCHEMA, PROFILES as WATCH_PROFILES, WatchProfile,
    build_input, check_reference, compiler_host, decode, require,
)


PROFILE = "arm-private-unix-explicit-lifecycle"
BUILD_KIND = "local-arm-lifecycle-rust-build"
ARM_LIBRARY = ("src/service/arm", "libgnunetarm")
STATISTICS_LIBRARY = ("src/service/statistics", "libgnunetstatistics")
C_TARGETS = {
    "c_client": ("arm", "client", "src/cli/arm/gnunet-arm", "bin"),
    "c_service": ("arm", "service", "src/service/arm/gnunet-service-arm", LIBEXEC),
    "c_statistics": (None, "service", "src/service/statistics/gnunet-service-statistics", LIBEXEC),
}
REQUIRED_LIBRARIES = {
    "c_service": {UTIL_LIBRARY[1]},
    "c_statistics": {UTIL_LIBRARY[1]},
}


class NativeTarget(NamedTuple):
    package: str
    program: str
    owner: str
    source: str


RUST_TARGETS = {
    "rust_client": NativeTarget("gnunet-arm-cli", "gnunet-arm", "apps/gnunet-arm", "src/bin/gnunet-arm.rs"),
    "rust_service": NativeTarget("gnunet-service-arm", "gnunet-service-arm", "apps/gnunet-service-arm", "src/main.rs"),
    "rust_helper": NativeTarget("gnunet-arm-client-host", "gnunet-arm-spawn-helper", "adapters/arm-client-std",
                                "src/bin/gnunet-arm-spawn-helper.rs"),
}


def watch_target(profile):
    return NativeTarget(profile.package, profile.program, "apps/" + profile.package, profile.source)


@dataclass(frozen=True)
class BuildProfile:
    name: str
    kind: str
    actors: dict
    c_targets: dict
    statistics_roles: dict


EXPLICIT = BuildProfile(PROFILE, BUILD_KIND, ACTORS, C_TARGETS, {"C-to-Rust": "rust_statistics"})


@dataclass(frozen=True)
class BuildRequirements:
    profile: str
    inputs: tuple[dict, ...]
    binaries: tuple[dict, ...]
    compiler: dict
    argv: list[str]
    host: dict
    generated: dict
    version: str
    watch_ref: dict | None
    watch_profile: WatchProfile | None


def staged_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    result = {}
    for owner, rows, families in (("statistics", reference["libraries"], (UTIL_LIBRARY, STATISTICS_LIBRARY)),
                                  ("arm", reference["arm"]["libraries"], (ARM_LIBRARY,))):
        directories = {stem: source for source, stem in families}
        stems = set()
        for row in rows:
            path = absolute(row["path"])
            stem = path.name.split(".so", 1)[0]
            require(path.parent == prefix / "lib" and stem in directories
                    and (path.name == stem + ".so" or path.name.startswith(stem + ".so."))
                    and type(row["symlink"]) is bool, "unexpected staged ARM library: " + str(path))
            if not row["symlink"]:
                require(str(path) not in result, "duplicate staged ARM library: " + str(path))
                result[str(path)] = {"path": str(build / directories[stem] / path.name), "sha256": row["sha256"]}
                stems.add(stem)
        require(stems == directories.keys(), "missing original " + owner + " reference library")
    return result


def check_libraries(mappings, staged, actor):
    required = REQUIRED_LIBRARIES.get(actor, set())
    official, stems = {}, set()
    digests = {ref["sha256"] for ref in staged.values()}
    for row in mappings:
        path, digest = row["mapped_path"], row["artifact"]["sha256"]
        name = absolute(path).name
        if name.startswith("libgnunet") or digest in digests:
            require(actor in C_TARGETS and path in staged and staged[path]["sha256"] == digest,
                    "unbound official C library in ARM actor: " + actor)
            official[path] = staged[path]
            stems.add(name.split(".so", 1)[0])
    require(required <= stems, "missing native GNUnet library in ARM actor: " + actor)
    return official


def command_refs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong original ARM reference build commands")
    refs = []
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "unsuccessful or unrelated ARM reference build command: " + row["name"])
        refs.append({"path": row["log"], "sha256": row["log_sha256"]})
    return refs


def reference_build(artifacts, receipt, report, reference, c_targets):
    inputs = receipt["implementation_inputs"]
    version = check_reference(artifacts, receipt, report, reference)
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong reviewed ARM C builder or reference policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    refs = command_refs(reference["commands"], ("meson-setup", "meson-build"), build.parent)
    refs += command_refs(reference["tool_versions"], ("meson-version", "compiler-version"), build.parent)
    setup, compile = (row["argv"] for row in reference["commands"])
    require(setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and {PurePosixPath(target[2]).name for target in c_targets.values()} <= set(compile[6:])
            and reference["tool_versions"][0]["argv"] == [setup[0], "--version"]
            and reference["tool_versions"][1]["argv"] ==
                [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong original ARM reference build targets, source or tools")
    libraries = str(prefix / "lib")
    require(reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libraries,
                                                 "DYLD_LIBRARY_PATH": libraries}, "wrong staged ARM C loader")
    generated = reference["generated_config"]
    config, = reference["arm"]["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and absolute(config["path"]) == build / "src/service/arm/arm.conf",
            "wrong original generated ARM inputs")
    c_refs = {}
    for actor, (group, role, name, install) in c_targets.items():
        c_binary = (reference[group] if group else reference)["artifacts"][role]
        staged = report["participants"][actor]
        require(staged == {"path": c_binary["path"], "sha256": c_binary["sha256"]}
                and absolute(staged["path"]) == prefix / install / PurePosixPath(name).name
                and absolute(c_binary["built_path"]) == build / name,
                "wrong staged ARM reference executable: " + actor)
        c_refs[actor] = {"path": c_binary["built_path"], "sha256": c_binary["sha256"]}
    return [*refs, generated, config], c_refs, generated, version


def check_cargo(raw, actor, target, workspace, inputs, *, fresh=False):
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1].get("success") is True, "missing successful terminal ARM Cargo build")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    for row in compiled:
        for value in (row["manifest_path"], row["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs,
                        "unbound local input in ARM Cargo build: " + str(path))
    output = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(output) == 1, "ARM Cargo build did not isolate one executable target")
    row, = output
    require(row["executable"] == actor["path"] and row["profile"]["test"] is False
            and row["manifest_path"] == str(workspace / target.owner / "Cargo.toml")
            and row["target"]["src_path"] == str(workspace / target.owner / target.source)
            and row["target"]["kind"] == ["bin"] and row["target"]["name"] == target.program
            and (not fresh or row["fresh"] is False), "wrong native ARM Cargo output: " + target.program)


def rust_build_refs(artifacts, receipt, report, reference, rust, kind):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == kind
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys() and report["rust_build"].keys() == RUST_TARGETS.keys(),
            "wrong native ARM Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong native ARM lockfile")
    refs = [rust["compiler"]]
    for role, target in RUST_TARGETS.items():
        actor, record = report["participants"][role], rust["actors"][role]
        directory = absolute(record["argv"][5])
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(directory), "-p", target.package, "--bin", target.program]
                and actor == record["binary"] and absolute(actor["path"]) == directory / "debug" / target.program,
                "wrong native ARM Rust build command or binary: " + role)
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(retained == {"path": target.program + ".cargo.jsonl", "sha256": log["sha256"]},
                "different original and retained ARM Cargo log: " + role)
        check_cargo(artifacts.observed(retained), actor, target, workspace, inputs)
        refs.append(log)
    return workspace, refs


def watch_build_refs(receipt, report, rust, watch, workspace, role, profile):
    record, build = watch
    inputs = receipt["implementation_inputs"]
    sources = build["source_inputs"]
    target = watch_target(profile)
    require(type(build["schema"]) is int and build["schema"] == WATCH_BUILD_SCHEMA
            and build["kind"] == WATCH_BUILD_KIND and successful(build)
            and build["host"] == rust["host"] and build["lockfile"] == rust["lockfile"]
            and {"Cargo.lock", target.owner + "/Cargo.toml", target.owner + "/" + target.source}
                <= sources.keys() and sources.items() <= inputs.items(), "wrong shared STATISTICS build provenance")
    actor = report["participants"][role]
    require(build["binary"] == actor and build["compiler"]["sha256"] == rust["compiler"]["sha256"],
            "shared STATISTICS executable or toolchain differs from the original build")
    cargo, stderr, compiler = (build[key] for key in ("cargo_log", "cargo_stderr", "compiler"))
    directory = absolute(cargo["path"]).parent
    suffix = PurePosixPath(record["path"]).parts
    require(directory.name == profile.direction and len(suffix) >= 2
            and (directory / "build-result.json").parts[-len(suffix):] == suffix
            and cargo["path"] == str(directory / "cargo.jsonl")
            and stderr["path"] == str(directory / "cargo.stderr")
            and compiler["path"] == str(directory / "rustc-info.txt")
            and workspace == absolute(build["lockfile"]["path"]).parent,
            "unrelated shared STATISTICS build files")
    return [cargo, stderr, compiler]


def build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, *, profile=EXPLICIT):
    direction = receipt["direction"]
    active = tuple(actor for actor in profile.actors[direction] if actor is not None)
    refs, c_refs, generated, version = reference_build(artifacts, receipt, report, reference, profile.c_targets)
    workspace, rust_refs = rust_build_refs(artifacts, receipt, report, reference, rust, profile.kind)
    refs.extend([*rust_refs, *mapped])
    statistics_role = profile.statistics_roles.get(direction)
    watch_profile = WATCH_PROFILES[direction] if statistics_role is not None else None
    require((watch is not None) == (watch_profile is not None), "missing or unrelated shared STATISTICS build")
    if watch is not None:
        refs.extend(watch_build_refs(receipt, report, rust, watch, workspace, statistics_role, watch_profile))
    binaries = [report["participants"][actor] for actor in active]
    binaries.extend(c_refs[actor] for actor in active if actor in c_refs)
    native = "rust_service" if direction == "C-to-Rust" else "rust_client"
    return BuildRequirements(profile.name, tuple(refs), tuple(binaries), rust["compiler"], rust["actors"][native]["argv"],
                             rust["host"], generated, version, watch[0] if watch is not None else None, watch_profile)


def validate_build(artifacts, receipt, requirements):
    build = receipt["build"]
    expected = [build_input(build, ref) for ref in requirements.inputs]
    if requirements.watch_ref is not None:
        expected.append(requirements.watch_ref)
    compiler = build_input(build, requirements.compiler)
    host = compiler_host(artifacts.read(compiler))
    require(build["profile"] == requirements.profile and build["argv"] == requirements.argv
            and build["toolchain"] == {"host": requirements.host, "rustc": compiler}
            and host.split("-", 1)[0] == requirements.host["machine"]
            and len(build["inputs"]) == len(expected)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} ==
                {ref["path"]: ref["sha256"] for ref in expected}, "wrong frozen ARM build provenance")
    require(len(build["binaries"]) == len(requirements.binaries), "wrong built ARM actor set")
    for actor in requirements.binaries:
        build_input({"inputs": build["binaries"]}, actor)
    header = artifacts.read(build_input(build, requirements.generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{requirements.version}"'.encode()], "wrong generated ARM C version")
    if requirements.watch_ref is not None:
        watch = decode(artifacts.read(requirements.watch_ref))
        cargo = absolute(watch["cargo_log"]["path"])
        target_dir = cargo.parent.parent / "target"
        profile = requirements.watch_profile
        target = watch_target(profile)
        argv = ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", target.package,
                "--bin", target.program, "--target", host, "--target-dir", str(target_dir), "--message-format=json"]
        if profile.feature is not None:
            argv.extend(("--no-default-features", "--features", profile.feature))
        require(watch["argv"] == argv
                and absolute(watch["binary"]["path"]) == target_dir / host / "debug" / target.program,
                "wrong shared STATISTICS native build command")
        raw = artifacts.read(build_input(build, watch["cargo_log"]))
        check_cargo(raw, watch["binary"], target, absolute(watch["lockfile"]["path"]).parent,
                    watch["source_inputs"], fresh=True)
