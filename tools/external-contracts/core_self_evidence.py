#!/usr/bin/env python3
"""Verify frozen CORE self delivery and the empty monitor snapshot on private Linux IPC."""

import argparse
import configparser
from dataclasses import dataclass
from pathlib import Path
import re
import shlex

from reference.daemon_compare.configuration import unix_service_options
from reference.daemon_compare.identity import parse_peer_line
from reference.layout import CONFIG_HEADER, LIBEXEC, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import (
    Artifacts, REVISION, bounded, build_input, check_reference, compiler_host, decode, require, sha,
)


PROFILE = "core-private-unix-local-self"
ADAPTER = "core-local-self-linux"
CASE = "core.init-loopback:case:2"
RUN_PROFILE = "core"
RUN_KIND = "official-c-core-self-loop"
BUILD_KIND = "local-core-self-rust-build"
CONFIG = "core.conf"
SERVICES = ("statistics", "pils", "core")
ROLES = ("statistics", "pils", "pils-identity", "core", "core-client")
IDENTITY_ROLE = "pils-identity"
PROBE = "c-client/core-self-client"
PROBE_BUILD = "c-client/build-result.json"
PROBE_SOURCE = "tools/reference/core_self_client.c"
PROBE_SOURCES = (PROBE_SOURCE, "tools/reference/build_core_self_client.py", "tools/reference/build_api_probe.py")
C_TARGETS = {
    "c_statistics": ("src/service/statistics/gnunet-service-statistics", LIBEXEC, "service"),
    "c_pils": ("src/service/pils/gnunet-service-pils", LIBEXEC, "pils"),
    "c_identity": ("src/cli/pils/gnunet-pils", "bin", "identity"),
    "c_service": ("src/service/core/gnunet-service-core", LIBEXEC, "service"),
}
RUST_TARGETS = {
    "rust_client": ("example", "native-core-probe", "adapters/core-client-std", "examples/native-core-probe.rs"),
    "rust_service": ("bin", "gnunet-service-core", "apps/gnunet-service-core", "src/main.rs"),
}
RUST_PACKAGES = {"rust_client": "gnunet-core-client-host", "rust_service": "gnunet-service-core"}
CORE_LIBRARY = ("src/service/core", "libgnunetcore")
LIBRARIES = {stem: directory for directory, stem in (
    CORE_LIBRARY, UTIL_LIBRARY, ("src/service/statistics", "libgnunetstatistics"),
    ("src/service/pils", "libgnunetpils"), ("src/lib/hello", "libgnunethello"),
    ("src/service/transport", "libgnunettransportcore"),
    ("src/service/transport", "libgnunettransportapplication"),
)}
PROBE_LIBRARIES = (CORE_LIBRARY[1], UTIL_LIBRARY[1])
CHECKPOINTS = ("ready_images", "pre_stop_images")


@dataclass(frozen=True)
class Direction:
    name: str
    service: str
    client: str

    @property
    def actors(self):
        return dict(zip(ROLES, ("c_statistics", "c_pils", "c_identity", self.service, self.client)))

    @property
    def rust_actor(self):
        return self.service if self.service.startswith("rust_") else self.client


DIRECTIONS = {profile.name: profile for profile in (
    Direction("C-to-Rust", "rust_service", "c_client"),
    Direction("Rust-to-C", "c_service", "rust_client"),
)}


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, profile):
    participants = report["participants"]
    directions = report["directions"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == RUN_KIND and report["reference_profile"] == RUN_PROFILE
            and directions.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == C_TARGETS.keys() | RUST_TARGETS.keys() | {"c_client"}
            and len({ref["sha256"] for ref in participants.values()}) == len(participants)
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None,
            "invalid original CORE comparison result")
    row = directions[profile.name]
    statuses = {item["status"] for item in directions.values()}
    require(row["status"] == "passed" and statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed"),
            "selected CORE direction or original comparison did not complete")
    visible = {role: actor for role, actor in profile.actors.items() if role != IDENTITY_ROLE}
    require(row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True
            and tuple(cmd["name"] for cmd in row["commands"]) == ROLES
            and row["linux_image_capture"] == {
                "status": "matched", "matched": visible, "unobserved_one_shot": [IDENTITY_ROLE],
            }, "incomplete CORE actor set, live capture or cleanup")
    return row


def direction_ref(artifacts, profile, ref):
    require(not Path(ref["path"]).is_absolute(), "original CORE observation must be run-relative")
    return artifacts.run_ref({**ref, "path": f"{profile.name}/{ref['path']}"})


def command_log(command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original CORE actor log")
    return {"path": name, "sha256": command[channel + "_sha256"]}


def retained_records(artifacts, report, row, profile):
    refs = [artifacts.run_ref(reference_record(report))]
    for role, (_, program, _, _) in RUST_TARGETS.items():
        log = report["rust_build"][role]
        require(log["path"] == f"{program}.cargo.jsonl", "wrong retained original CORE Cargo log")
        refs.append(artifacts.run_ref(log))
    if profile.client == "c_client":
        probe = report["c_client_build"]
        require(probe["path"] == PROBE_BUILD, "wrong retained CORE probe build")
        refs.append(artifacts.run_ref(probe))
    refs.append(direction_ref(artifacts, profile, row["configuration"]))
    for index, command in enumerate(row["commands"], start=1):
        refs.extend(direction_ref(artifacts, profile, command_log(command, index, channel))
                    for channel in ("stdout", "stderr"))
        if command["name"] != IDENTITY_ROLE:
            for phase in CHECKPOINTS:
                refs.extend(artifacts.run_ref(item["artifact"]) for item in command[phase]["mapped_files"])
    result = {}
    for ref in refs:
        require(result.setdefault(ref["path"], ref["sha256"]) == ref["sha256"],
                "conflicting frozen CORE artifacts")
    return result


def check_configuration(raw, original):
    runtime = absolute(original)
    require(runtime.parent.as_posix() == "/tmp" and runtime.name.startswith("gn-core-"),
            "CORE runtime was not private")
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read_string(raw.decode("utf-8"))
    expected = {
        "PATHS": {"gnunet_home": str(runtime), "gnunet_user_runtime_dir": str(runtime)},
        "PEER": {"private_key": str(runtime / "peer.key")},
    }
    for name in (*SERVICES, "transport"):
        endpoint = str(runtime / (name + ".sock"))
        require(len(endpoint.encode()) < 108, "invalid original CORE Unix endpoint")
        expected[name] = {option.lower(): str(value) for option, value in unix_service_options(endpoint).items()}
    expected["statistics"]["database"] = str(runtime / "statistics.db")
    require(not cfg.defaults() and {name: dict(cfg[name]) for name in cfg.sections()} == expected,
            "wrong private CORE Unix configuration")
    return runtime


def check_transcript(stdout, expected):
    require(stdout == b"READY " + expected + b"\nSELF " + expected + b"\nSNAPSHOT_END\n",
            "CORE transcript does not show exact self delivery and the empty snapshot terminator")


def require_runtime(artifacts, report, row, profile, staged):
    config = row["configuration"]
    require(config["path"] == CONFIG, "wrong original CORE configuration")
    runtime = check_configuration(artifacts.read(direction_ref(artifacts, profile, config)), row["owned_runtime"])
    participants = report["participants"]
    probe = absolute(participants["c_client"]["path"])
    require(probe.parts[-2:] == tuple(Path(PROBE).parts), "wrong original CORE probe location")
    common = ["-c", str(probe.parent.parent / profile.name / CONFIG), "-L", "ERROR"]
    checks = {check["name"]: check for check in row["checks"]}
    require(len(checks) == len(row["checks"]) and all(check["passed"] is True for check in checks.values()),
            "duplicate or unsuccessful CORE checks")
    required = {"one-canonical-pils-identity", "pils-identity-exit", "core-client-exit",
                "self-delivery-and-monitor-terminal", "transport-not-started", "configuration-unchanged",
                "peer-key-unchanged"}
    for role in SERVICES:
        required.update(role + "-" + suffix for suffix in
                        ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed"))
    if profile.service == "rust_service":
        required.add("core-initialized-stdout")
    require(checks.keys() == required, "incomplete original CORE lifecycle checks")
    commands = dict(zip(ROLES, row["commands"]))
    pids = [command["pid"] for command in commands.values()]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == len(pids),
            "invalid CORE child process identities")
    results, uids, used_libraries = [], set(), {}
    for index, (role, command) in enumerate(commands.items(), start=1):
        actor = profile.actors[role]
        participant = participants[actor]
        require(command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is (role not in SERVICES) and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if role in SERVICES else None)
                and not any(command.get(flag) for flag in (
                    "launch_failure", "interrupted", "forced_kill", "forced_cleanup", "timed_out",
                    "deferred_signals", "inherited_fds", "stdin",
                )), "unclean CORE actor: " + role)
        uses_options = actor != "rust_client"
        argv = [participant["path"], *(common if uses_options else ())]
        require(command.get("configuration") == (config if uses_options else None),
                "wrong configuration binding for CORE actor: " + role)
        stdout, _ = (artifacts.read(direction_ref(artifacts, profile, command_log(command, index, channel)))
                     for channel in ("stdout", "stderr"))
        if role in SERVICES:
            owner = checks[role + "-owns-listener"]["observation"]
            require(owner["pid"] == command["pid"] and type(owner["uid"]) is int and owner["uid"] >= 0,
                    "wrong observed CORE Unix listener owner: " + role)
            uids.add(owner["uid"])
            require(checks[role + "-graceful-exit"]["observation"] == {"actual": 0, "expected": 0},
                    "wrong observed CORE actor exit: " + role)
            if role == "core" and actor == "rust_service":
                ready = "READY " + hex_peer.decode("ascii")
                require(checks["core-initialized-stdout"]["observation"] == {
                    "owned_pid": command["pid"], "line": ready,
                } and ready.encode("ascii") in stdout.splitlines(), "wrong initialized Rust CORE identity")
        else:
            require(checks[role + "-exit"]["observation"] == {"actual": 0, "expected": 0},
                    "wrong observed CORE caller exit: " + role)
            if role == IDENTITY_ROLE:
                peer, hex_peer = parse_peer_line(stdout)
                require(peer.decode("ascii") == row["pils_identity"], "PILS identity differs from the reported peer")
                argv.append("-1")
                require(all(phase not in command for phase in CHECKPOINTS), "PILS query was not observed live")
            else:
                expected = peer if uses_options else hex_peer
                if not uses_options:
                    argv.extend(("probe-interop", str(runtime / "core.sock")))
                argv.extend((expected.decode("ascii"), str(runtime / "client-gate")))
                check_transcript(stdout, expected)
        require(command["argv"] == argv, "wrong original CORE actor argv: " + role)
        if role == IDENTITY_ROLE:
            continue
        before, after = (command[phase] for phase in CHECKPOINTS)
        require(before == after, "CORE actor mappings changed during observation")
        binary, dependencies = check_images(artifacts, before, participant)
        official = check_libraries(before["mapped_files"][1:], staged, actor)
        used_libraries.update(official)
        results.append({"role": role, "argv": argv, "binary": binary,
                        "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                        "loaded_files_before": dependencies, "loaded_files_after": dependencies,
                        "exit_code": command["exit_code"], "termination": "exited"})
    require(len(uids) == 1, "CORE listeners did not belong to the same private user")
    return results, list(used_libraries.values())


def staged_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    result = {}
    for item in (*reference["libraries"], *reference[RUN_PROFILE]["libraries"]):
        path = absolute(item["path"])
        stem = path.name.split(".so", 1)[0]
        require(path.parent == prefix / "lib" and stem in LIBRARIES and
                (path.name == stem + ".so" or path.name.startswith(stem + ".so.")),
                "wrong staged official CORE library")
        if item["symlink"] is False:
            record = {"path": str(build / LIBRARIES[stem] / path.name), "sha256": item["sha256"]}
            require(result.setdefault(str(path), record) == record, "conflicting official CORE library")
    return result


def check_libraries(mappings, staged, actor):
    official, stems = {}, set()
    official_digests = {ref["sha256"] for ref in staged.values()}
    for item in mappings:
        path, digest = item["mapped_path"], item["artifact"]["sha256"]
        if Path(path).name.startswith("libgnunet") or digest in official_digests:
            require(not actor.startswith("rust_") and path in staged and staged[path]["sha256"] == digest,
                    "CORE actor mapped an unbound official C library")
            official[path] = staged[path]
            stems.add(Path(path).name.split(".so", 1)[0])
    required = set(PROBE_LIBRARIES) if actor == "c_client" else (set() if actor.startswith("rust_") else {UTIL_LIBRARY[1]})
    require(required <= stems, "CORE official actor did not map its required library")
    return official


def check_cargo(raw, actor, role, inputs):
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1].get("success") is True, "missing successful terminal CORE Cargo build")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    targets = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(targets) == 1, "CORE Cargo build did not isolate one executable target")
    target, = targets
    kind, name, owner, source = RUST_TARGETS[role]
    manifest = absolute(target["manifest_path"])
    suffix = tuple(Path(owner, "Cargo.toml").parts)
    require(manifest.parts[-len(suffix):] == suffix, "wrong CORE Rust target manifest")
    workspace = manifest.parents[len(suffix) - 1]
    require(target["executable"] == actor["path"] and target["profile"]["test"] is False
            and target["target"]["kind"] == [kind] and target["target"]["name"] == name
            and target["target"]["src_path"] == str(workspace / owner / source)
            and "Cargo.lock" in inputs, "wrong production executable in CORE Cargo build")
    for row in compiled:
        for original in (row["manifest_path"], row["target"]["src_path"]):
            path = absolute(original)
            if path.is_relative_to(workspace):
                relative = path.relative_to(workspace)
                require(str(relative) in inputs, "unbound local input in original CORE Cargo build: " + str(relative))
    return workspace


def rust_build_refs(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys(), "wrong native CORE Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong original CORE Rust lockfile")
    refs = [rust["compiler"]]
    for role, (kind, program, _, _) in RUST_TARGETS.items():
        actor = report["participants"][role]
        record = rust["actors"][role]
        target = absolute(record["argv"][5])
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(target), "-p", RUST_PACKAGES[role], "--" + kind, program]
                and actor == record["binary"] and absolute(actor["path"]).is_relative_to(target),
                "wrong native CORE Rust build command or binary: " + role)
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(log["sha256"] == retained["sha256"], "CORE Cargo log differs between build and run: " + role)
        actual = check_cargo(artifacts.observed(retained), actor, role, inputs)
        require(actual == workspace, "CORE Rust actor was built from a different checkout")
        refs.append(log)
    return workspace, refs


def command_refs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong retained CORE build command set")
    refs = []
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "unsuccessful or unrelated CORE build command")
        refs.append({"path": row["log"], "sha256": row["log_sha256"]})
    return refs


def c_participant_files(reference, participants, profile):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    refs = []
    for actor in profile.actors.values():
        if actor not in C_TARGETS:
            continue
        source, install, name = C_TARGETS[actor]
        published = reference["artifacts"] if actor == "c_statistics" else reference[RUN_PROFILE]["artifacts"]
        value = published[name]
        require(participants[actor] == {"path": value["path"], "sha256": value["sha256"]}
                and absolute(value["path"]) == prefix / install / Path(source).name
                and absolute(value["built_path"]) == build / source, "wrong staged normal CORE actor: " + actor)
        refs.append({"path": value["built_path"], "sha256": value["sha256"]})
    return refs


def check_probe(reference, report, probe, workspace, public, inputs):
    actor = report["participants"]["c_client"]
    require(type(probe["schema"]) is int and probe["schema"] == 1 and probe["kind"] == "local-core-self-client-build"
            and probe["status"] == "passed" and probe["reference_receipt"]["sha256"] == report["reference_receipt_sha256"]
            and absolute(probe["reference_receipt"]["path"]) == absolute(reference["build"]).parent / "build-result.json"
            and probe["executable"] == actor, "wrong original CORE public API build")
    actor_path = absolute(actor["path"])
    refs = command_refs(probe["commands"], ("compiler-version", "compile"), actor_path.parent)
    prefix, source = (absolute(reference[key]) for key in ("prefix", "source"))
    library_dir = prefix / "lib"
    flags = reference["build_environment"]
    compiler = shlex.split(flags.get("CC", "cc"))
    command = [probe["compiler"]["path"], *compiler[1:]]
    require(absolute(command[0]).name == Path(compiler[0]).name
            and probe["commands"][0]["argv"] == [*command, "--version"], "wrong CORE probe compiler")
    libraries = [str(library_dir / (stem + ".so")) for stem in PROBE_LIBRARIES]
    expected_inputs = {str(workspace / name): inputs[name] for name in PROBE_SOURCES}
    expected_inputs[public["path"]] = public["sha256"]
    aliases = {row["path"]: row["sha256"] for row in (*reference["libraries"], *reference[RUN_PROFILE]["libraries"])}
    expected_inputs.update((path, aliases[path]) for path in libraries)
    require(probe["inputs"] == expected_inputs, "CORE C probe inputs differ from the reviewed public API build")
    argv = [*command, *shlex.split(flags.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE",
            "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-I" + str(absolute(public["path"]).parent),
            "-I" + str(source / "src/include"), *shlex.split(flags.get("CPPFLAGS", "")), str(workspace / PROBE_SOURCE),
            *shlex.split(flags.get("LDFLAGS", "")), "-Xlinker", "-rpath", "-Xlinker", str(library_dir),
            "-Xlinker", "-rpath-link", "-Xlinker", str(library_dir), *libraries, "-o", str(actor_path)]
    require(probe["commands"][1]["argv"] == argv, "wrong actual CORE C probe link command")
    return refs


def build_requirements(artifacts, receipt, report, reference, rust, profile, mapped):
    inputs = receipt["implementation_inputs"]
    version = check_reference(artifacts, receipt, report, reference)
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong reviewed CORE C build or reference policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    refs = command_refs(reference["commands"], ("meson-setup", "meson-build"), build.parent)
    versions = command_refs(reference["tool_versions"], ("meson-version", "compiler-version"), build.parent)
    setup, compile = (row["argv"] for row in reference["commands"])
    require(setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and {Path(path).name for path, _, _ in C_TARGETS.values()} <= set(compile[6:])
            and reference["tool_versions"][0]["argv"] == [setup[0], "--version"]
            and reference["tool_versions"][1]["argv"] ==
                [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong original official CORE build targets, source or tools")
    generated = reference["generated_config"]
    configs = reference[RUN_PROFILE]["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and [absolute(ref["path"]) for ref in configs] == [
                build / "src/service/core/core.conf", build / "src/service/pils/pils.conf", build / PUBLIC_CONFIG_HEADER,
            ], "wrong official CORE generated inputs")
    workspace, rust_refs = rust_build_refs(artifacts, receipt, report, reference, rust)
    refs.extend([*versions, generated, *configs, *mapped, *rust_refs,
                 *c_participant_files(reference, report["participants"], profile)])
    if profile.client == "c_client":
        probe = decode(artifacts.observed(report["c_client_build"]))
        refs.extend(check_probe(reference, report, probe, workspace, configs[-1], inputs))
        for stem in PROBE_LIBRARIES:
            alias = str(prefix / "lib" / (stem + ".so"))
            require(any(ref["sha256"] == probe["inputs"][alias] and Path(ref["path"]).name.split(".so", 1)[0] == stem
                        for ref in mapped), "CORE C probe was not linked to its actual mapped library")
    return refs, generated, version


def validate_build(artifacts, receipt, report, rust, profile, requirements):
    build = receipt["build"]
    originals, generated, version = requirements
    expected = [build_input(build, ref) for ref in originals]
    compiler = build_input(build, rust["compiler"])
    host = compiler_host(artifacts.read(compiler))
    require(build["profile"] == PROFILE and build["argv"] == rust["actors"][profile.rust_actor]["argv"]
            and build["toolchain"] == {"host": rust["host"], "rustc": compiler}
            and host.split("-", 1)[0] == rust["host"]["machine"]
            and len(build["inputs"]) == len(expected)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} ==
                {ref["path"]: ref["sha256"] for ref in expected}, "wrong frozen CORE build provenance")
    actors = [report["participants"][actor] for actor in profile.actors.values()]
    binaries = {"inputs": build["binaries"]}
    require(len(build["binaries"]) == len(actors), "wrong built CORE actor set")
    for actor in actors:
        build_input(binaries, actor)
    header = artifacts.read(build_input(build, generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{version}"'.encode()], "wrong official CORE generated version")


def verify(root, receipt):
    profile = DIRECTIONS[receipt["direction"]]
    require(receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER and receipt["requirement"] == CASE
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed CORE slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original CORE result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, profile)
    require(artifacts.by_path == retained_records(artifacts, report, row, profile), "wrong frozen CORE artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, mapped = require_runtime(artifacts, report, row, profile, staged_libraries(reference))
    require(receipt["processes"] == processes, "receipt differs from the original CORE actor observations")
    requirements = build_requirements(artifacts, receipt, report, reference, rust, profile, mapped)
    validate_build(artifacts, receipt, report, rust, profile, requirements)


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
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, configparser.Error) as error:
        raise SystemExit(f"CORE evidence rejected: {error}")
