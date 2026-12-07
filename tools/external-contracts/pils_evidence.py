#!/usr/bin/env python3
"""Verify the frozen private Unix PILS API comparison."""

import argparse
import configparser
from pathlib import Path
import re
import shlex

from reference.daemon_compare.configuration import unix_service_options
from reference.daemon_compare.identity import parse_peer_line
from reference.daemon_compare.pils_contract import CONFIG, DIRECTIONS, GATE_READY, KIND
from reference.daemon_compare.pils_contract import OBSERVATIONS, PHASES, PROFILE as RUN_PROFILE, RUST_TARGETS, transcript
from reference.layout import CONFIG_HEADER, LIBEXEC, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, build_input, check_reference, compiler_host
from statistics_watch_initial import decode, require, sha

PROFILE = "pils-private-unix-operations"
ADAPTER = "pils-operations-linux"
CASE = "pils.key-operations:case:1"
BUILD_KIND = "local-pils-operations-rust-build"
C_ACTORS = {
    "c_service": ("service", "src/service/pils/gnunet-service-pils", LIBEXEC),
    "c_identity": ("identity", "src/cli/pils/gnunet-pils", "bin"),
}
LIBRARIES = {stem: directory for directory, stem in (
    ("src/service/pils", "libgnunetpils"), ("src/lib/hello", "libgnunethello"), UTIL_LIBRARY,
)}
PROBE = "c-client/pils-client"
PROBE_BUILD = "c-client/build-result.json"
PROBE_SOURCE = "tools/reference/pils_client.c"
SERVICES = ("pils", "pils-restarted")
ROLES = (SERVICES[0], "pils-identity", OBSERVATIONS[0][0], OBSERVATIONS[1][0],
         SERVICES[1], OBSERVATIONS[2][0])


def run_records(report, direction):
    participants = report["participants"]
    directions = report["directions"]
    require(report["schema"] == 1 and report["kind"] == KIND and report["reference_profile"] == RUN_PROFILE
            and directions.keys() == DIRECTIONS.keys() and "failure" not in report
            and participants.keys() == C_ACTORS.keys() | RUST_TARGETS.keys() | {"c_client"}
            and len({ref["sha256"] for ref in participants.values()}) == len(participants)
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None, "wrong original PILS comparison")
    row = directions[direction]
    statuses = {value["status"] for value in directions.values()}
    require(statuses <= {"passed", "failed"} and row["status"] == "passed" and "failure" not in row
            and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True
            and tuple(cmd["name"] for cmd in row["commands"]) == ROLES, "incomplete PILS comparison direction")
    return row


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def prefix_ref(artifacts, direction, ref):
    require(not Path(ref["path"]).is_absolute(), "PILS observation must be run-relative")
    return artifacts.run_ref({**ref, "path": f"{direction}/{ref['path']}"})


def command_log(artifacts, direction, command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "unexpected original PILS actor log")
    return prefix_ref(artifacts, direction, {"path": name, "sha256": command[channel + "_sha256"]})


def retained_records(artifacts, report, row, direction):
    refs = [artifacts.run_ref(reference_record(report)), prefix_ref(artifacts, direction, row["configuration"])]
    for actor, (_, program, _, _, _) in RUST_TARGETS.items():
        log = report["rust_build"][actor]
        require(log["path"] == f"{program}.cargo.jsonl", "wrong retained PILS Cargo log")
        refs.append(artifacts.run_ref(log))
    if direction == "C-to-Rust":
        require(report["c_client_build"]["path"] == PROBE_BUILD, "wrong retained PILS probe build")
        refs.append(artifacts.run_ref(report["c_client_build"]))
    for index, command in enumerate(row["commands"], 1):
        refs.extend(command_log(artifacts, direction, command, index, channel) for channel in ("stdout", "stderr"))
        if command["name"] != "pils-identity":
            refs.extend(artifacts.run_ref(item["artifact"]) for phase in PHASES
                        for item in command[phase]["mapped_files"])
    seen = {}
    for ref in refs:
        require(seen.setdefault(ref["path"], ref["sha256"]) == ref["sha256"], "conflicting PILS artifact")
    return seen


def check_configuration(raw, runtime):
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read_string(raw.decode("utf-8"))
    expected = {
        "PATHS": {"gnunet_home": str(runtime), "gnunet_user_runtime_dir": str(runtime)},
        "PEER": {"private_key": str(runtime / "peer.key")},
        "pils": {option.lower(): str(value) for option, value in unix_service_options(runtime / "pils.sock").items()},
    }
    require(runtime.parent == Path("/tmp") and runtime.name.startswith("gn-pils-")
            and len(expected["pils"]["unixpath"].encode()) < 108 and not cfg.defaults()
            and {name: dict(cfg[name]) for name in cfg.sections()} == expected, "wrong private PILS configuration")


def staged_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    result = {}
    for row in (*reference["libraries"], *reference[RUN_PROFILE]["libraries"]):
        path = absolute(row["path"])
        stem = path.name.split(".so", 1)[0]
        require(path.parent == prefix / "lib" and stem in LIBRARIES
                and (path.name == stem + ".so" or path.name.startswith(stem + ".so.")), "wrong staged PILS library")
        if row["symlink"] is False:
            ref = {"path": str(build / LIBRARIES[stem] / path.name), "sha256": row["sha256"]}
            require(result.setdefault(str(path), ref) == ref, "conflicting staged PILS library")
    return result


def check_libraries(mappings, staged, actor):
    digests = {ref["sha256"] for ref in staged.values()}
    official = {}
    for mapped in mappings:
        path, digest = mapped["mapped_path"], mapped["artifact"]["sha256"]
        if Path(path).name.startswith("libgnunet") or digest in digests:
            require(not actor.startswith("rust_") and path in staged and staged[path]["sha256"] == digest,
                    "PILS actor used an unbound C library")
            official[path] = staged[path]
    required = set(LIBRARIES) if actor == "c_client" else ({UTIL_LIBRARY[1]} if actor == "c_service" else set())
    require(required <= {Path(path).name.split(".so", 1)[0] for path in official}, "wrong official PILS library set")
    return official


def require_runtime(artifacts, report, row, direction, staged):
    participants = report["participants"]
    service, client, identity = DIRECTIONS[direction]
    config = row["configuration"]
    runtime = absolute(row["owned_runtime"])
    probe = absolute(participants["c_client"]["path"])
    require(config["path"] == CONFIG and probe.parts[-2:] == Path(PROBE).parts, "wrong PILS artifact location")
    check_configuration(artifacts.read(prefix_ref(artifacts, direction, config)), runtime)
    common = ["-c", str(probe.parent.parent / direction / CONFIG), "-L", "ERROR"]
    checks = {item["name"]: item for item in row["checks"]}
    required = {"configuration-unchanged", "one-canonical-pils-identity", "peer-key-unchanged", "pils-identity-exit"}
    required.update(name + "-" + fact for name in SERVICES
                    for fact in ("owns-listener", "listening", "stopped-on-request", "graceful-exit", "socket-removed"))
    required.update(name + "-" + fact for name, _, _ in OBSERVATIONS
                    for fact in ("exit", "exact-result", "original-service-alive"))
    require(len(checks) == len(row["checks"]) and checks.keys() == required
            and all(item["passed"] is True for item in checks.values()), "wrong original PILS observations")
    commands = row["commands"]
    pids = {command["pid"] for command in commands}
    require(len(pids) == len(commands) and all(type(pid) is int and pid > 0 for pid in pids), "PILS process PID alias")
    modes = {name: (mode, suffix) for name, mode, suffix in OBSERVATIONS}
    processes, used_libraries, uids = [], {}, set()
    for index, command in enumerate(commands, 1):
        name = command["name"]
        daemon = name in SERVICES
        actor = service if daemon else (identity if name == "pils-identity" else client)
        participant = participants[actor]
        require(command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is not daemon and successful(command)
                and command.get("stop_signal") == ("SIGTERM" if daemon else None)
                and not any(command.get(flag) for flag in (
                    "launch_failure", "interrupted", "forced_kill", "forced_cleanup", "timed_out", "deferred_signals",
                    "inherited_fds", "stdin",
                )), "unclean PILS actor: " + name)
        uses_config = daemon or actor != "rust_client"
        argv = [participant["path"], *(common if uses_config else ())]
        require(command.get("configuration") == (config if uses_config else None), "wrong PILS command configuration")
        stdout, stderr = (artifacts.read(command_log(artifacts, direction, command, index, channel))
                          for channel in ("stdout", "stderr"))
        exit_check = name + ("-graceful-exit" if daemon else "-exit")
        require(checks[exit_check]["observation"] == {"actual": 0, "expected": 0}, "wrong original PILS exit")
        if daemon:
            owner = checks[name + "-owns-listener"]["observation"]
            require(owner["pid"] == command["pid"] and type(owner["uid"]) is int and owner["uid"] >= 0,
                    "wrong observed PILS Unix listener owner")
            uids.add(owner["uid"])
        elif name == "pils-identity":
            peer, hex_peer = parse_peer_line(stdout)
            require(peer.decode("ascii") == row["peer"] and command["argv"] == [*argv, "-1"]
                    and all(phase not in command for phase in PHASES), "wrong configured peer observation")
            continue
        else:
            mode, suffix = modes[name]
            chosen_peer = peer if uses_config else hex_peer
            argv += [row["peer"]] if uses_config else [str(runtime / "pils.sock"), str(runtime / "peer.key")]
            if not uses_config or mode != "reference":
                argv.append(mode)
            require(stdout == transcript(chosen_peer, suffix) and stderr.startswith(GATE_READY),
                    "wrong PILS operations, HELLO replay, or restart readback")
        require(command["argv"] == argv, "wrong original PILS actor arguments")
        ready, final = (command[phase] for phase in PHASES)
        require(ready == final, "PILS actor mappings changed during observation")
        binary, loaded = check_images(artifacts, ready, participant)
        used_libraries.update(check_libraries(ready["mapped_files"][1:], staged, actor))
        processes.append({"role": name, "argv": argv, "binary": binary,
                          "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                          "loaded_files_before": loaded, "loaded_files_after": loaded,
                          "exit_code": command["exit_code"], "termination": "exited"})
    require(len(uids) == 1, "PILS listeners did not belong to the same user")
    return processes, list(used_libraries.values())


def command_refs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong original PILS build command set")
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "unsuccessful or unrelated PILS build command")
    return [{"path": row["log"], "sha256": row["log_sha256"]} for row in rows]


def check_cargo(raw, actor, spec, workspace, inputs):
    kind, name, owner, source, _ = spec
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1]["success"] is True, "wrong terminal PILS Cargo message")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    matches = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(matches) == 1, "PILS Cargo output must bind one executable")
    target, = matches
    require(target["executable"] == actor["path"] and target["profile"]["test"] is False
            and target["target"]["kind"] == [kind] and target["target"]["name"] == name
            and target["manifest_path"] == str(workspace / owner / "Cargo.toml")
            and target["target"]["src_path"] == str(workspace / owner / source), "wrong PILS Cargo target")
    for row in compiled:
        for original in ("manifest_path", "target"):
            path = absolute(row[original] if original == "manifest_path" else row[original]["src_path"])
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local PILS Cargo input")


def rust_build_refs(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    require(rust["schema"] == 1 and rust["kind"] == BUILD_KIND and successful(rust)
            and rust["source_inputs"] == inputs and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys(), "wrong native PILS Rust build provenance")
    lockfile = rust["lockfile"]
    workspace = absolute(lockfile["path"]).parent
    require(lockfile == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]}, "wrong PILS lockfile")
    refs = [rust["compiler"]]
    for role, spec in RUST_TARGETS.items():
        kind, program, _, _, package = spec
        record, actor = rust["actors"][role], report["participants"][role]
        target = absolute(record["argv"][5])
        expected = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                    "--target-dir", str(target), "-p", package, "--" + kind, program]
        if kind == "example":
            expected.extend(("--features", "local-key"))
        require(record["argv"] == expected and record["binary"] == actor
                and absolute(actor["path"]).is_relative_to(target), "wrong Rust PILS executable build")
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(log["sha256"] == retained["sha256"], "PILS Cargo build and run log differ")
        check_cargo(artifacts.observed(retained), actor, spec, workspace, inputs)
        refs.append(log)
    return workspace, refs


def probe_build_refs(reference, report, probe, workspace, public, inputs, mapped):
    actor = report["participants"]["c_client"]
    binary = absolute(actor["path"])
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    require(probe["schema"] == 1 and probe["kind"] == "local-pils-client-build"
            and probe["status"] == "passed" and probe["executable"] == actor
            and probe["reference_receipt"] == {"path": str(build.parent / "build-result.json"),
                                               "sha256": report["reference_receipt_sha256"]}, "wrong PILS C probe build")
    refs = command_refs(probe["commands"], ("compiler-version", "compile"), binary.parent)
    settings = reference["build_environment"]
    compiler = shlex.split(settings.get("CC", "cc"))
    command = [probe["compiler"]["path"], *compiler[1:]]
    require(absolute(command[0]).name == Path(compiler[0]).name
            and probe["commands"][0]["argv"] == [*command, "--version"], "wrong PILS C compiler")
    aliases = {row["path"]: row["sha256"] for row in (*reference["libraries"], *reference[RUN_PROFILE]["libraries"])}
    lib = prefix / "lib"
    libraries = [str(lib / (stem + ".so")) for stem in ("libgnunetpils", "libgnunethello", UTIL_LIBRARY[1])]
    names = (PROBE_SOURCE, "tools/reference/pils_daemons.py", "tools/reference/build_api_probe.py")
    expected = {str(workspace / name): inputs[name] for name in names}
    expected[public["path"]] = public["sha256"]
    expected.update((path, aliases[path]) for path in libraries)
    require(probe["inputs"] == expected, "C probe differs from the reviewed PILS build inputs")
    argv = [*command, *shlex.split(settings.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE",
            "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-I" + str(absolute(public["path"]).parent),
            "-I" + str(source / "src/include"), *shlex.split(settings.get("CPPFLAGS", "")),
            str(workspace / PROBE_SOURCE), *shlex.split(settings.get("LDFLAGS", "")), "-Xlinker",
            "-rpath", "-Xlinker", str(lib), "-Xlinker", "-rpath-link", "-Xlinker", str(lib), *libraries,
            "-o", str(binary)]
    require(probe["commands"][1]["argv"] == argv, "wrong original PILS C client link command")
    for lib_alias in libraries:
        stem = Path(lib_alias).name.split(".so", 1)[0]
        require(any(Path(item["path"]).name.split(".so", 1)[0] == stem and item["sha256"] == aliases[lib_alias]
                    for item in mapped), "PILS probe did not map its linked official library")
    return refs


def build_requirements(artifacts, receipt, report, reference, rust, direction, mapped):
    inputs = receipt["implementation_inputs"]
    version = check_reference(artifacts, receipt, report, reference)
    require(reference["schema"] == 1 and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong reviewed PILS C builder or policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    refs = command_refs(reference["commands"], ("meson-setup", "meson-build"), build.parent)
    refs.extend(command_refs(reference["tool_versions"], ("meson-version", "compiler-version"), build.parent))
    setup, compile = (row["argv"] for row in reference["commands"])
    require(setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and {Path(path).name for _, path, _ in C_ACTORS.values()} <= set(compile[6:])
            and reference["tool_versions"][0]["argv"] == [setup[0], "--version"]
            and reference["tool_versions"][1]["argv"] ==
                [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong normal PILS official build")
    generated = reference["generated_config"]
    configs = reference[RUN_PROFILE]["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER and [absolute(ref["path"]) for ref in configs] ==
            [build / "src/service/pils/pils.conf", build / PUBLIC_CONFIG_HEADER], "wrong generated PILS build inputs")
    workspace, rust_refs = rust_build_refs(artifacts, receipt, report, reference, rust)
    refs.extend([generated, *configs, *mapped, *rust_refs])
    for actor in DIRECTIONS[direction]:
        if actor not in C_ACTORS:
            continue
        name, path, install = C_ACTORS[actor]
        record = reference[RUN_PROFILE]["artifacts"][name]
        require(report["participants"][actor] == {"path": record["path"], "sha256": record["sha256"]}
                and absolute(record["path"]) == prefix / install / Path(path).name
                and absolute(record["built_path"]) == build / path, "wrong official PILS executable")
        refs.append({"path": record["built_path"], "sha256": record["sha256"]})
    if direction == "C-to-Rust":
        probe = decode(artifacts.observed(report["c_client_build"]))
        refs.extend(probe_build_refs(reference, report, probe, workspace, configs[-1], inputs, mapped))
    return refs, generated, version


def validate_build(artifacts, receipt, report, rust, direction, required):
    build = receipt["build"]
    originals, generated, version = required
    inputs = [build_input(build, ref) for ref in originals]
    compiler = build_input(build, rust["compiler"])
    rust_actor = "rust_service" if direction == "C-to-Rust" else "rust_client"
    require(build["profile"] == PROFILE and build["argv"] == rust["actors"][rust_actor]["argv"]
            and build["toolchain"] == {"host": rust["host"], "rustc": compiler}
            and compiler_host(artifacts.read(compiler)).split("-", 1)[0] == rust["host"]["machine"]
            and len(build["inputs"]) == len(inputs)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} ==
                {ref["path"]: ref["sha256"] for ref in inputs}, "wrong frozen PILS build provenance")
    actors = [report["participants"][actor] for actor in DIRECTIONS[direction]]
    require(len(build["binaries"]) == len(actors), "wrong built PILS actor set")
    for actor in actors:
        build_input({"inputs": build["binaries"]}, actor)
    header = artifacts.read(build_input(build, generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")] ==
            [f'#define PACKAGE_VERSION "{version}"'.encode()], "wrong generated PILS version")


def verify(root, receipt):
    direction = receipt["direction"]
    require(receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER and receipt["requirement"] == CASE
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed PILS slot")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original PILS result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen PILS artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, mapped = require_runtime(artifacts, report, row, direction, staged_libraries(reference))
    require(receipt["processes"] == processes, "PILS receipt omitted or substituted an observed actor")
    required = build_requirements(artifacts, receipt, report, reference, rust, direction, mapped)
    validate_build(artifacts, receipt, report, rust, direction, required)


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
        raise SystemExit(f"PILS evidence rejected: {error}")
