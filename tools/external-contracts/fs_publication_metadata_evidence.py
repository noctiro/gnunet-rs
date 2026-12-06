#!/usr/bin/env python3
"""Verify a frozen Linux comparison of public-URI metadata written by Rust."""

import argparse
import configparser
from dataclasses import dataclass
from pathlib import Path
import re
import shlex

from reference.daemon_compare.fs_metadata_contract import (
    CASES, CONNECTION_ROLES, EGO, PROFILE as RUN_PROFILE, RUST_CLI_FEATURES, RUST_TARGETS, SERVICE_ROLES,
    cargo_feature_args, publisher_arguments, reader_arguments, reader_stdout,
)
from reference.layout import CONFIG_HEADER, FS_LIBRARY, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, check_connection, check_images, successful
from statistics_watch_initial import (
    Artifacts, REVISION, bounded, build_input, check_reference, compiler_host, decode, require, sha,
)


OPERATION = "fs.publication-metadata"
CASE = OPERATION + ":case:1"
PROFILE = "fs-private-linux-publication-metadata"
DIRECTION = "Rust-to-C"
ADAPTER = "fs-publication-metadata-linux"
BUILD_KIND = "local-fs-publication-metadata-rust-build"
RESULT_KIND = "official-c-fs-publication-metadata"
CONFIGURATION = "publication.conf"
C_EXECUTABLE = "c-reader/fs_metadata_reader"
C_PROBE = Path(C_EXECUTABLE).with_name("build-result.json").as_posix()
REFERENCE_LIBRARIES = (FS_LIBRARY, ("src/service/datastore", "libgnunetdatastore"), UTIL_LIBRARY)
PROBE_SOURCE = "tools/reference/fs/metadata_reader.c"
PROBE_INPUTS = (PROBE_SOURCE, "tools/reference/build_fs_metadata_reader.py", "tools/reference/build_api_probe.py")
ROLES = tuple(SERVICE_ROLES) + tuple(CONNECTION_ROLES)


@dataclass(frozen=True)
class CImages:
    required: dict[str, str]
    staged: dict[str, str]

    def matches(self, image, official):
        mapped = {item["mapped_path"]: item["artifact"]["sha256"] for item in image["mapped_files"][1:]}
        libraries = {path: digest for path, digest in mapped.items() if Path(path).name.startswith("libgnunet")}
        if official:
            return self.required.items() <= libraries.items() <= self.staged.items()
        return not libraries and set(self.staged.values()).isdisjoint(mapped.values())


def run_records(report):
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RESULT_KIND and report["status"] == "passed"
            and report["reference_profile"] == RUN_PROFILE and report["directions"].keys() == {DIRECTION}
            and report["participants"].keys() == RUST_TARGETS.keys() | {"c_reader"}
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid or incomplete original FS publication result")
    row = report["directions"][DIRECTION]
    require(row["status"] == "passed" and row["cleanup_errors"] == []
            and row["connections"].keys() == CONNECTION_ROLES.keys()
            and row["ublocks"].keys() == CASES.keys()
            and tuple(cmd["name"] for cmd in row["commands"]) == ROLES,
            "unqualified FS publication topology or cleanup")
    return row


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def retained_records(artifacts, report, row):
    """Project the closed set referenced by the native comparison."""
    refs = [artifacts.run_ref(reference_record(report)), artifacts.run_ref(report["c_reader_build"])]
    require(report["c_reader_build"]["path"] == C_PROBE, "wrong retained metadata reader build")
    for actor, (program, _) in RUST_TARGETS.items():
        retained = report["rust_build"][actor]
        require(retained["path"] == f"rust-build/{program}.jsonl", "wrong retained original Cargo log")
        refs.append(artifacts.run_ref(retained))
    def direction_ref(ref):
        require(not Path(ref["path"]).is_absolute(), "run artifact must be relative")
        return artifacts.run_ref({**ref, "path": f"{DIRECTION}/{ref['path']}"})

    refs.extend(map(direction_ref, (row["configuration"], *row["ublocks"].values())))
    seen = {}
    for index, (role, command) in enumerate(zip(ROLES, row["commands"]), start=1):
        for channel in ("stdout", "stderr"):
            name = f"{index:02d}-{role}.{channel}"
            require(command[channel] == name, "uncorrelated FS publication actor log")
            refs.append(direction_ref({"path": name, "sha256": command[channel + "_sha256"]}))
        pair = epochs(row, command)
        for phase in pair:
            for item in phase["mapped_files"]:
                ref = direction_ref(item["artifact"])
                require(seen.setdefault(ref["path"], ref["sha256"]) == ref["sha256"], "conflicting actor images")
    return {ref["path"]: ref["sha256"] for ref in refs} | seen


def epochs(row, command):
    if command["name"] in SERVICE_ROLES:
        return command["ready_images"], command["pre_stop_images"]
    exchange = row["connections"][command["name"]]
    return exchange["images_before"], exchange["images_after"]


def configuration(raw, expected_runtime):
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(raw.decode("utf-8"))
    runtime = absolute(expected_runtime)
    data = runtime / "data"
    require(runtime.parent == Path("/tmp") and runtime.name.startswith("gn-fs-")
            and not config.defaults()
            and set(config.sections()) == {"PATHS", "identity", "datastore", "identity-rust",
                                          "datastore-sqlite", "statistics"}
            and dict(config["PATHS"]) == {
                "gnunet_home": str(runtime), "gnunet_data_home": str(data),
                "gnunet_user_runtime_dir": str(runtime), "gnunet_runtime_dir": str(runtime),
            }
            and dict(config["identity-rust"]) == {"directory": str(data / "identity")}
            and dict(config["datastore-sqlite"]) == {"filename": str(data / "datastore.db")}
            and dict(config["statistics"]) == {"disable": "YES"}, "wrong private FS publication configuration")
    endpoints = {name: str(runtime / (name + ".sock")) for name in SERVICE_ROLES}
    for name, endpoint in endpoints.items():
        expected = {"hostname": "localhost", "unixpath": endpoint, "port": "0",
                    "unix_match_uid": "YES", "unix_match_gid": "NO", "start_on_demand": "NO"}
        if name == "datastore":
            expected.update(database="sqlite", quota="32 MB")
        require(len(endpoint.encode()) < 108 and dict(config[name]) == expected, "wrong private FS service endpoint")
    return endpoints


def public_key(raw):
    prefix, suffix = f"{EGO} - ".encode("ascii"), b" - EdDSA\n"
    key = raw.removeprefix(prefix).removesuffix(suffix)
    require(raw == prefix + key + suffix and re.fullmatch(rb"[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{58}", key),
            "the native IDENTITY result is not a single EdDSA public key")
    return key.decode("ascii")


def library_refs(reference, probe):
    """Match every linked alias to the canonical staged library and build output."""
    prefix, build = (absolute(reference[key]) for key in ("prefix", "build"))
    libdir = prefix / "lib"
    result = {}
    for family, stem in REFERENCE_LIBRARIES:
        alias = str(libdir / (stem + ".so"))
        digest = probe["inputs"][alias]
        rows = reference["libraries"] if stem == UTIL_LIBRARY[1] else reference[RUN_PROFILE]["libraries"]
        canonical = [absolute(row["path"]) for row in rows
                     if row.get("symlink") is False and row["sha256"] == digest
                     and absolute(row["path"]).parent == libdir
                     and (row["path"] == alias or row["path"].startswith(alias + "."))]
        require(len(canonical) == 1 and any(row["path"] == alias and row["sha256"] == digest for row in rows),
                "C probe linked an unbound official library: " + stem)
        library, = canonical
        result[library.as_posix()] = {"path": str(build / family / library.name), "sha256": digest}
    return result


def official_images(reference, probe):
    libdir = absolute(reference["prefix"]) / "lib"
    staged = {}
    for row in (*reference["libraries"], *reference[RUN_PROFILE]["libraries"]):
        path = absolute(row["path"])
        if row["symlink"] is False and path.parent == libdir and path.name.startswith("libgnunet"):
            require(staged.setdefault(str(path), row["sha256"]) == row["sha256"], "conflicting official C libraries")
    required = {path: ref["sha256"] for path, ref in library_refs(reference, probe).items()}
    return CImages(required, staged)


def command_refs(rows, names):
    require(tuple(row["name"] for row in rows) == names, "wrong set of original C build commands")
    result = []
    for row in rows:
        require(successful(row) and absolute(row["log"]).name == row["name"] + ".log",
                "invalid original C build result")
        result.append({"path": row["log"], "sha256": row["log_sha256"]})
    return result


def c_build_refs(reference, probe):
    return [reference["generated_config"], *reference[RUN_PROFILE]["generated_configurations"],
            *command_refs(reference["commands"], ("meson-setup", "meson-build")),
            *command_refs(reference["tool_versions"], ("meson-version", "compiler-version")),
            *command_refs(probe["commands"], ("compiler-version", "compile")),
            *library_refs(reference, probe).values()]


def check_c_build(artifacts, receipt, report, reference, probe, workspace):
    inputs, build = receipt["implementation_inputs"], receipt["build"]
    version = check_reference(artifacts, receipt, report, reference)
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong C reference builder or reference policy")
    c_root, source, prefix = (absolute(reference[key]) for key in ("build", "source", "prefix"))
    setup, compile = (row["argv"] for row in reference["commands"])
    require(setup[1:5] == ["setup", str(c_root), str(source), "--prefix=" + str(prefix)]
            and compile[:5] == [setup[0], "compile", "-C", str(c_root), "-j"]
            and "gnunetfs" in compile[6:], "official C build lacks the FS API")
    for ref in c_build_refs(reference, probe):
        build_input(build, ref)
    generated = reference["generated_config"]
    public, = reference[RUN_PROFILE]["generated_configurations"]
    require(generated["path"] == str(c_root / CONFIG_HEADER)
            and public["path"] == str(c_root / PUBLIC_CONFIG_HEADER), "wrong official generated headers")
    raw = artifacts.read(build_input(build, generated))
    require([line for line in raw.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{version}"'.encode()], "official C version does not match review")

    actor = report["participants"]["c_reader"]
    original = absolute(actor["path"])
    require(type(probe["schema"]) is int and probe["schema"] == 1
            and probe["kind"] == "local-fs-metadata-reader-build" and probe["status"] == "passed"
            and probe["reference_receipt"]["sha256"] == report["reference_receipt_sha256"]
            and probe["executable"] == actor and original.parts[-2:] == tuple(Path(C_EXECUTABLE).parts),
            "C metadata reader build did not bind the actual participant")
    libdir = prefix / "lib"
    aliases = [str(libdir / (stem + ".so")) for _, stem in REFERENCE_LIBRARIES]
    source_inputs = {str(workspace / name): inputs[name] for name in PROBE_INPUTS}
    source_inputs[public["path"]] = public["sha256"]
    require(probe["inputs"].keys() == source_inputs.keys() | set(aliases)
            and all(probe["inputs"][path] == digest for path, digest in source_inputs.items()),
            "wrong C probe source inputs")
    flags = reference["build_environment"]
    cc = shlex.split(flags.get("CC", "cc"))
    argv = [probe["compiler"]["path"], *cc[1:]]
    require(absolute(argv[0]).name == Path(cc[0]).name and probe["commands"][0]["argv"] == [*argv, "--version"],
            "wrong probe compiler")
    argv.extend([*shlex.split(flags.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE",
                 "-Wall", "-Wextra", "-Werror", "-I" + str(Path(public["path"]).parent),
                 "-I" + str(source / "src/include"), *shlex.split(flags.get("CPPFLAGS", "")),
                 str(workspace / PROBE_SOURCE), *shlex.split(flags.get("LDFLAGS", "")),
                 "-Xlinker", "-rpath", "-Xlinker", str(libdir), "-Xlinker", "-rpath-link", "-Xlinker", str(libdir),
                 *aliases, "-o", actor["path"]])
    require(probe["commands"][1]["argv"] == argv, "C metadata reader was not linked by the captured API build")
    require(build_input({"inputs": build["binaries"]}, actor)
            == artifacts.run_ref({"path": C_EXECUTABLE, "sha256": actor["sha256"]}), "unbound C executable")
    return official_images(reference, probe)


def check_rust_actor(artifacts, receipt, report, workspace, role, record, *, host):
    build, inputs = receipt["build"], receipt["implementation_inputs"]
    program, manifest = RUST_TARGETS[role]
    package = Path(manifest).parent.name
    argv = record["argv"]
    target = absolute(argv[5])
    actor = report["participants"][role]
    expected = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                "--target-dir", str(target), "-p", package, "--bin", program, *cargo_feature_args(role)]
    require(argv == expected and actor == record["binary"]
            and actor["path"] == str(target / "debug" / program), "wrong native FS Rust build command: " + role)
    build_input({"inputs": build["binaries"]}, actor)
    log = record["cargo_log"]
    retained_log = report["rust_build"][role]
    require(log["sha256"] == retained_log["sha256"], "different runtime and build Cargo log: " + role)
    build_input(build, log)
    events = [decode(line) for line in artifacts.observed(retained_log).splitlines() if line.strip()]
    require(events and [event for event in events if event["reason"] == "build-finished"] == [events[-1]]
            and events[-1].get("success") is True, "missing successful original Cargo build termination")
    compiled = [event for event in events if event["reason"] == "compiler-artifact"]
    for event in compiled:
        for item in (event["manifest_path"], event["target"]["src_path"]):
            path = absolute(item)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local Cargo build input")
    executables = [event for event in compiled if event["target"]["kind"] in (["bin"], ["example"])]
    require(len(executables) == 1, "expected one executable in the original Cargo build: " + role)
    output, = executables
    main = f"src/bin/{program}.rs" if role in RUST_CLI_FEATURES else "src/main.rs"
    target_info = output["target"]
    require(output["executable"] == actor["path"] and output["manifest_path"] == str(workspace / manifest)
            and output["profile"]["test"] is False
            and target_info["kind"] == ["bin"] and target_info["name"] == program
            and target_info["src_path"] == str(workspace / Path(manifest).parent / main)
            and "-linux-" in host, "wrong Rust production Cargo artifact: " + role)


def check_build(artifacts, receipt, report):
    build, inputs = receipt["build"], receipt["implementation_inputs"]
    rust = decode(artifacts.read(build["receipt"]))
    reference = decode(artifacts.observed(reference_record(report)))
    probe = decode(artifacts.observed(report["c_reader_build"]))
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys()
            and len(build["binaries"]) == len(report["participants"])
            and len({actor["sha256"] for actor in report["participants"].values()}) == len(report["participants"])
            and build["argv"] == rust["actors"]["rust_publish"]["argv"],
            "wrong native FS publication build provenance")
    compiler = build_input(build, rust["compiler"])
    host = compiler_host(artifacts.read(compiler))
    require(build["toolchain"] == {"rustc": compiler, "host": rust["host"]}
            and host.split("-", 1)[0] == rust["host"]["machine"], "wrong Linux Rust compiler")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong native FS lockfile")
    for role, actor in rust["actors"].items():
        check_rust_actor(artifacts, receipt, report, workspace, role, actor, host=host)
    return check_c_build(artifacts, receipt, report, reference, probe, workspace)


def processes(artifacts, report, row, c_libraries):
    """Bind command outputs to observed executable images and original sockets."""
    participants = report["participants"]
    prefix = absolute(participants["c_reader"]["path"]).parent.parent
    writers = dict(zip(ROLES, row["commands"]))
    pids = [cmd["pid"] for cmd in writers.values()]
    require(len(set(pids)) == len(ROLES) and all(type(pid) is int and pid > 0 for pid in pids),
            "invalid FS actor process ownership")
    checks = {entry["name"]: entry for entry in row["checks"]}
    require(len(checks) == len(row["checks"]) and all(entry["passed"] is True for entry in checks.values())
            and "configuration-unchanged" in checks, "FS publication checks or cleanup did not pass")
    cfg = row["configuration"]
    require(cfg["path"] == CONFIGURATION, "wrong original FS configuration name")
    artifacts.run /= DIRECTION
    try:
        endpoints = configuration(artifacts.observed(cfg), row["owned_runtime"])
        original_config = absolute(writers["identity"]["argv"][2])
        require(original_config == prefix / DIRECTION / CONFIGURATION, "wrong FS command configuration location")
        common = ["-c", str(original_config), "-L", "ERROR"]
        uid_map = {}
        rows = []
        key = None
        for role, cmd in writers.items():
            service = role in SERVICE_ROLES
            before, after = epochs(row, cmd)
            require(before == after, "runtime executable mappings changed: " + role)
            if service:
                participant = participants[SERVICE_ROLES[role]]
                uid = checks[role + "-owns-listener"]["observation"]
                lifecycle = ("listening", "graceful-exit", "stopped-on-request", "socket-removed", "bound-executable")
                require(type(uid["pid"]) is int and uid["pid"] == cmd["pid"]
                        and type(uid["uid"]) is int and uid["uid"] > 0
                        and {f"{role}-{name}" for name in lifecycle} <= checks.keys(),
                        "missing healthy private FS service lifecycle: " + role)
                uid_map[role] = uid["uid"]
                arguments = ()
            else:
                actor, peer = CONNECTION_ROLES[role]
                participant = participants[actor]
                require({role + "-exit", role + "-bound-executable-and-connection"} <= checks.keys(),
                        "missing FS client exit or connection check: " + role)
                check_connection({"original_connection": row["connections"][role]}, cmd, writers[peer],
                                 uid_map[peer], endpoints[peer])
                if role == "publish-uri":
                    arguments = publisher_arguments()
                elif role.startswith("read-"):
                    kind = role.removeprefix("read-")
                    arguments = reader_arguments(kind, key, prefix / DIRECTION / (kind + ".ublock"))
                else:
                    arguments = ("-C", EGO) if role == "create-ego" else ("-d", "-e", EGO)
            require(cmd["argv"] == [participant["path"], *common, *arguments] and cmd["configuration"] == cfg
                    and cmd["owned_process_group"] is True and cmd["diagnostic"] is False
                    and cmd["one_shot"] is (not service) and successful(cmd)
                    and cmd.get("stop_signal") == ("SIGTERM" if service else None)
                    and not any(cmd.get(flag) for flag in ("launch_failure", "timed_out", "forced_kill", "interrupted",
                                                           "forced_cleanup", "inherited_fds", "deferred_signals")),
                    "unclean or misconfigured normal FS actor: " + role)
            binary, loaded = check_images(artifacts, before, participant)
            is_c = role.startswith("read-")
            require(c_libraries.matches(before, official=is_c), "incorrect C/Rust FS library binding: " + role)
            stdout = artifacts.observed({"path": cmd["stdout"], "sha256": cmd["stdout_sha256"]})
            artifacts.observed({"path": cmd["stderr"], "sha256": cmd["stderr_sha256"]})
            if role == "show-public-ego":
                key = public_key(stdout)
            if role == "datastore":
                require(b"READY datastore sqlite\n" in stdout.splitlines(keepends=True)
                        and checks["datastore-initialized-stdout"]["observation"]
                        == {"owned_pid": cmd["pid"], "line": "READY datastore sqlite"}, "wrong DATASTORE backend readiness")
            if is_c:
                block = row["ublocks"][kind]
                require(stdout == reader_stdout(kind) and block["path"] == kind + ".ublock"
                        and checks[kind + "-authenticated-c-metadata"]["passed"] is True,
                        "C did not authenticate and read expected FS metadata")
                require(136 < len(artifacts.observed(block)) <= 65535, "invalid retained UBLOCK size")
            rows.append({"role": role, "argv": cmd["argv"], "binary": binary,
                         "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                         "exit_code": cmd["exit_code"], "termination": "exited",
                         "loaded_files_before": loaded, "loaded_files_after": loaded})
        require(len({ref["sha256"] for ref in row["ublocks"].values()}) == len(CASES),
                "KSK and SKS records must be distinct signed blocks")
        return rows
    finally:
        artifacts.run = artifacts.run.parent


def verify(root, receipt):
    require((receipt["requirement"], receipt["profile"], receipt["direction"], receipt["adapter"], receipt["build"]["profile"])
            == (CASE, PROFILE, DIRECTION, ADAPTER, PROFILE)
            and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong FS metadata review slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original publication result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report)
    require(artifacts.by_path == retained_records(artifacts, report, row), "FS publication artifact closure differs")
    require(receipt["processes"] == processes(artifacts, report, row, check_build(artifacts, receipt, report)),
            "FS publication receipt differs from original actor observations")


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
    except (AttributeError, OSError, ValueError, KeyError, TypeError, IndexError, configparser.Error) as error:
        raise SystemExit(f"FS publication metadata evidence rejected: {error}")
