#!/usr/bin/env python3
"""Verify a frozen official C directory scan using the installed Rust helper."""

import argparse
from pathlib import Path
import re
import shlex

from fs_scan_result import PROFILE as RUN_PROFILE, official_libraries, require_fs_scan_result
from reference.daemon_compare.fs_scan_contract import HELPER, DEPTH_CASE, SCAN_CASES
from reference.layout import CONFIG_HEADER, FS_LIBRARY, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from statistics_watch_initial import (
    Artifacts, REVISION, bounded, build_input, check_reference, compiler_host, decode, require, sha,
)


OPERATION = "fs.directory-scanner"
CASE = OPERATION + ":case:1"
PROFILE = "fs-private-linux-directory-scanner"
ADAPTER = "fs-directory-scanner-linux"
DIRECTION = "C-to-Rust"
BUILD_KIND = "local-fs-directory-scanner-rust-build"
NORMAL_CASES = tuple(case for case in SCAN_CASES if case != DEPTH_CASE)
ROLES = tuple("c-scanner-" + case for case in NORMAL_CASES)
PROBE_SOURCE = "tools/reference/fs/directory_scanner.c"
PROBE_BUILDER = "tools/reference/build_api_probe.py"
RUNNER = "tools/reference/fs_directory_scanner.py"


def absolute(value):
    path = Path(value)
    require(path.is_absolute() and ".." not in path.parts and path.as_posix() == value,
            "invalid original FS capture path")
    return path


def capture(artifacts, report):
    cases = report["directions"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == "official-c-fs-directory-scanner" and report["status"] == "passed"
            and report["reference_profile"] == RUN_PROFILE and cases.keys() == {DIRECTION},
            "wrong FS scanner comparison")
    row = cases[DIRECTION]
    require(row["status"] == "passed" and row["cleanup_errors"] == []
            and row["extraction_provider"] == "rust-native", "unclean FS scan or wrong extraction provider")
    verified = require_fs_scan_result(artifacts.root / artifacts.run, DIRECTION, row, report, relocated=True)
    for scan in verified.scans.values():
        c_maps = scan.trace["caller"]["images"]["launching_helper"]["mapped_files"]
        c_dependencies = {item["artifact"]["sha256"] for item in c_maps[1:]
                          if Path(item["mapped_path"]).name.startswith("libgnunet")}
        for image in scan.trace["helper"]["images"].values():
            require(all(not Path(item["mapped_path"]).name.startswith("libgnunet")
                        and item["artifact"]["sha256"] not in c_dependencies for item in image["mapped_files"][1:]),
                    "Rust helper mapped an official C library")
    return verified


def frozen_artifacts(artifacts, verified):
    return {str(artifacts.run / path): digest for path, digest in verified.artifacts.items()}


def scanner_processes(artifacts, verified):
    """Project the C API owners; the paired Rust child stays in each kernel trace."""
    processes = []
    for case, role in zip(NORMAL_CASES, ROLES):
        scan = verified.scans[case]
        caller = scan.trace["caller"]
        before, after = (caller["images"][phase] for phase in ("launching_helper", "exiting"))
        base = scan.trace_path.parent

        def loaded(epoch):
            return {str(artifacts.run / base / path): digest for path, digest in epoch["loaded_files"].items()}

        binary = artifacts.run_ref({"path": str(base / before["binary"]["path"]), "sha256": before["binary"]["sha256"]})
        processes.append({"role": role, "argv": caller["images"]["executed"]["argv"],
                          "binary": binary, "binary_before": binary["sha256"],
                          "binary_after": after["binary"]["sha256"], "exit_code": caller["exit_code"],
                          "termination": "exited", "loaded_files_before": loaded(before),
                          "loaded_files_after": loaded(after)})
    return processes


def official_build_libraries(reference, probe):
    built = absolute(reference["build"])
    for path, digest in official_libraries(reference, probe).items():
        directory, _ = next(family for family in (FS_LIBRARY, UTIL_LIBRARY) if path.name.startswith(family[1] + ".so"))
        yield {"path": str(built / directory / path.name), "sha256": digest}


def command_logs(build, rows, names):
    require(tuple(row["name"] for row in rows) == names, "wrong set of original C build commands")
    for row in rows:
        require(type(row["exit_code"]) is int and row["exit_code"] == 0
                and absolute(row["log"]).name == row["name"] + ".log", "unsuccessful original C build command")
        build_input(build, {"path": row["log"], "sha256": row["log_sha256"]})


def check_c_build(artifacts, receipt, run, c_actor, workspace):
    build, inputs = receipt["build"], receipt["implementation_inputs"]
    c = decode(artifacts.observed({"path": "reference-build.json", "sha256": run["reference_receipt_sha256"]}))
    probe = decode(artifacts.observed(run["c_probe_build"]))
    version = check_reference(artifacts, receipt, run, c)
    build_dir, source, prefix = (absolute(c[key]) for key in ("build", "source", "prefix"))
    require(c["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and c["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "C build used a different builder or reference policy")
    command_logs(build, c["commands"], ("meson-setup", "meson-build"))
    command_logs(build, c["tool_versions"], ("meson-version", "compiler-version"))
    setup, compile = (row["argv"] for row in c["commands"])
    require(setup[1:5] == ["setup", str(build_dir), str(source), "--prefix=" + str(prefix)]
            and compile[:5] == [setup[0], "compile", "-C", str(build_dir), "-j"]
            and "gnunetfs" in compile[6:], "wrong Meson FS build target or source")
    generated = c["generated_config"]
    require(generated["path"] == str(build_dir / CONFIG_HEADER), "wrong private C configuration")
    raw = artifacts.read(build_input(build, generated))
    require([line for line in raw.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{version}"'.encode()], "wrong configured C version")
    public, = c[RUN_PROFILE]["generated_configurations"]
    require(public["path"] == str(build_dir / PUBLIC_CONFIG_HEADER), "wrong public C configuration")
    build_input(build, public)

    command_logs(build, probe["commands"], ("compiler-version", "compile"))
    libdir = prefix / "lib"
    fs_lib, util_lib = (str(libdir / (family[1] + ".so")) for family in (FS_LIBRARY, UTIL_LIBRARY))
    local = {str(workspace / name): inputs[name] for name in (PROBE_SOURCE, PROBE_BUILDER, RUNNER)}
    require(probe["inputs"].keys() == local.keys() | {public["path"], fs_lib, util_lib}
            and all(probe["inputs"][path] == digest for path, digest in local.items())
            and probe["inputs"][public["path"]] == public["sha256"], "wrong probe source or generated header")
    flags = c["build_environment"]
    cc = shlex.split(flags.get("CC", "cc"))
    argv = [probe["compiler"]["path"], *cc[1:]]
    require(absolute(argv[0]).name == Path(cc[0]).name
            and probe["commands"][0]["argv"] == [*argv, "--version"], "wrong scanner C compiler")
    argv.extend([*shlex.split(flags.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE",
                 "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-I" + str(Path(public["path"]).parent),
                 "-I" + str(source / "src/include"), *shlex.split(flags.get("CPPFLAGS", "")),
                 str(workspace / PROBE_SOURCE), *shlex.split(flags.get("LDFLAGS", "")), "-Xlinker", "-rpath",
                 "-Xlinker", str(libdir), "-Xlinker", "-rpath-link", "-Xlinker", str(libdir),
                 fs_lib, util_lib, "-o", c_actor["path"]])
    require(probe["commands"][1]["argv"] == argv, "C caller was not linked by the captured API build")
    for library in official_build_libraries(c, probe):
        build_input(build, library)
    return c


def check_build(artifacts, receipt, report):
    build, inputs = receipt["build"], receipt["implementation_inputs"]
    rust = decode(artifacts.read(build["receipt"]))
    c_actor, rust_actor = (report["participants"][role] for role in ("c_probe", "rust_helper"))
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and type(rust["exit_code"]) is int and rust["exit_code"] == 0 and rust["host"]["system"] == "Linux"
            and rust["binary"] == rust_actor and c_actor["sha256"] != rust_actor["sha256"]
            and rust["source_inputs"] == inputs and rust["source_revision"] == report["source_revision"]
            and re.fullmatch(r"[0-9a-f]{40}", rust["source_revision"]) is not None
            and rust["argv"] == build["argv"], "wrong native FS helper build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong native FS helper lockfile")
    target = absolute(rust["argv"][5])
    require(rust["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                              "--target-dir", str(target), "-p", HELPER, "--bin", HELPER]
            and rust_actor["path"] == str(target / "debug" / HELPER), "wrong Cargo build target for FS helper")
    compiler = build_input(build, rust["compiler"])
    require(build["toolchain"] == {"rustc": compiler, "host": rust["host"]}, "wrong FS helper toolchain")
    host = compiler_host(artifacts.read(compiler))
    require(host.split("-", 1)[0] == rust["host"]["machine"], "FS helper host does not match the native Rust compiler")

    binaries = {"inputs": build["binaries"]}
    require(len(build["binaries"]) == 2
            and build_input(binaries, c_actor) == artifacts.run_ref({"path": f"c-probe/{RUN_PROFILE}", "sha256": c_actor["sha256"]}),
            "unbound FS scanner executable")
    build_input(binaries, rust_actor)
    events = [decode(line) for line in artifacts.read(build_input(build, rust["cargo_log"])).splitlines()]
    require(events and [event for event in events if event["reason"] == "build-finished"] == [events[-1]]
            and events[-1].get("success") is True, "missing successful original Cargo build termination")
    compiled = [event for event in events if event["reason"] == "compiler-artifact"]
    for event in compiled:
        for value in (event["manifest_path"], event["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local Cargo build input")
    output, = (event for event in compiled if event["target"]["kind"] in (["bin"], ["example"]))
    owner = workspace / "apps" / HELPER
    require(output["executable"] == rust_actor["path"] and output["profile"]["test"] is False
            and output["manifest_path"] == str(owner / "Cargo.toml") and output["target"]["src_path"] == str(owner / "src/main.rs")
            and output["target"]["kind"] == ["bin"] and output["target"]["name"] == HELPER, "wrong production Cargo artifact")
    c = check_c_build(artifacts, receipt, report, c_actor, workspace)
    require(c["host"] == rust["host"], "C caller and Rust helper were built for different hosts")


def verify(root, receipt):
    require((receipt["requirement"], receipt["profile"], receipt["direction"], receipt["adapter"], receipt["build"]["profile"])
            == (CASE, PROFILE, DIRECTION, ADAPTER, PROFILE)
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong FS scanner review slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original scanner result")
    report = decode(artifacts.read(receipt["observation"]))
    verified = capture(artifacts, report)
    require(artifacts.by_path == frozen_artifacts(artifacts, verified)
            and receipt["processes"] == scanner_processes(artifacts, verified),
            "FS scanner receipt differs from the frozen artifact or process closure")
    check_build(artifacts, receipt, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    raw = bounded(args.receipt)
    verify(args.evidence_root, decode(raw))
    print(f'{{"receipt_sha256": "{sha(raw)}", "semantic_verdict": "pass"}}')


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, OSError, ValueError, KeyError, TypeError, IndexError) as error:
        raise SystemExit(f"FS scanner evidence rejected: {error}")
