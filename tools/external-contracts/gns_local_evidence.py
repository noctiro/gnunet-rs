#!/usr/bin/env python3
"""Verify private, same-zone A/AAAA publication and opposing GNS lookups on Linux."""

import argparse
from pathlib import Path, PurePosixPath
import re
import shlex

from arm_lifecycle_build import (
    BuildRequirements, NativeTarget, WATCH_PROFILES, check_cargo, command_refs, validate_build, watch_build_refs,
)
from reference.build_targets import OPTIONAL_ACTORS, PLUGIN_DIR, STATISTICS_LIBRARIES, STATISTICS_TARGETS, build_commands
from reference.daemon_compare import gns_local_contract as local
from reference.daemon_compare.configuration import configuration_bytes
from reference.daemon_compare.gns_query_output import lookup_answers
from reference.layout import CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import Artifacts, REVISION, bounded, check_reference, decode, require, sha


CASE = "gns.local-private-address-lookup:case:1"
PROFILE = "gns-private-unix-local-lookup"
ADAPTER = "gns-local-lookup-linux"
BUILD_KIND = "local-gns-lookup-rust-build"
C_ACTORS = OPTIONAL_ACTORS[local.REFERENCE_PROFILE]
C_TARGETS = {"c_" + name.replace("-", "_"): target for name, target in C_ACTORS.executables.items()}
C_TARGETS["c_statistics"] = STATISTICS_TARGETS["service"]
PUBLIC_KEY = re.compile(rb"[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{58}\n")
SETUP = ("create-zone", "get-zone", "publish-a", "publish-aaaa", "list-private")
LOOKUPS = ("lookup-a", "lookup-aaaa")
WATCH_DIRECTION = "C-to-Rust"


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_row(report, direction):
    directions, participants = report["directions"], report["participants"]
    network = report["network"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == local.RUN_KIND and report["reference_profile"] == local.REFERENCE_PROFILE
            and directions.keys() <= local.DIRECTIONS.keys() and direction in directions
            and participants.keys() == C_TARGETS.keys() | local.RUST_TARGETS.keys()
            and len({ref["path"] for ref in participants.values()}) == len(participants)
            and len({ref["sha256"] for ref in participants.values()}) == len(participants)
            and all(absolute(ref["path"]) and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"])
                    for ref in participants.values())
            and report["rust_build"].keys() == local.RUST_LOG_TARGETS.keys()
            and ("statistics_watch_build" in report) == (WATCH_DIRECTION in directions)
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"]) is not None
            and "failure" not in report
            and network.keys() == {"parent_netns", "netns"}
            and all(type(value) is int and value > 0 for value in network.values())
            and network["parent_netns"] != network["netns"], "wrong original private GNS comparison")
    row = directions[direction]
    statuses = {item["status"] for item in directions.values()}
    require(row["status"] == "passed" and statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed")
            and "failure" not in row and row["cleanup_errors"] == [] and row["owned_runtime_removed"] is True,
            "selected GNS direction or private runtime cleanup did not complete")
    return row


def direction_ref(direction, ref):
    name = Path(ref["path"])
    require(name.name == ref["path"] and name.name not in ("", ".", ".."), "nonlocal original GNS artifact")
    return {"path": f"{direction}/{name.name}", "sha256": ref["sha256"]}


def command_log(command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original GNS command log")
    return {"path": name, "sha256": command[channel + "_sha256"]}


def retained_records(artifacts, report, row, direction):
    refs = [reference_record(report)]
    for role, (_, program, _) in local.RUST_LOG_TARGETS.items():
        log = report["rust_build"][role]
        require(log["path"] == f"{program}.cargo.jsonl", "wrong retained original GNS Cargo log")
        refs.append(log)
    if direction == WATCH_DIRECTION:
        ref = report["statistics_watch_build"]
        require(ref["path"] == local.STATISTICS_WATCH_BUILD, "wrong retained original WATCH build path")
        refs.append(ref)
    configs = row["configurations"]
    require({role: ref["path"] for role, ref in configs.items()} == local.CONFIGURATIONS,
            "wrong original GNS configuration set")
    refs.extend(direction_ref(direction, ref) for ref in configs.values())
    for index, command in enumerate(row["commands"], 1):
        refs.extend(direction_ref(direction, command_log(command, index, channel)) for channel in ("stdout", "stderr"))
        if command["name"] in local.daemon_roles(direction):
            for phase in local.IMAGE_PHASES:
                refs.extend(item["artifact"] for item in command[phase]["mapped_files"])
    result = {}
    for ref in refs:
        path = artifacts.run_ref(ref)["path"]
        require(result.setdefault(path, ref["sha256"]) == ref["sha256"], "conflicting frozen GNS artifacts")
    return result


def validate_transcript(stdout):
    expected = [(f"{label}.{local.ZONE}:\n".encode(),
                 f"  {kind} {local.RECORD_LIFETIME_US} [r] {value}\n".encode())
                for label, kind, value in local.RECORDS]
    lines = stdout.splitlines(keepends=True)
    require(len(lines) == 2 * len(expected) and sorted(zip(lines[::2], lines[1::2])) == sorted(expected),
            "NAMESTORE did not list exactly the two original private records")


def command_plan(names, client, service, zone_key):
    """Bind every argv and successful transcript to this operation's original role."""
    plan = {
        "create-zone": (service + "_identity_cli", "service", ["-C", local.ZONE], None),
        "get-zone": (service + "_identity_cli", "service", ["-d", "-e", local.ZONE, "-q"], None),
        "list-private": (service + "_namestore_cli", "service", ["-z", local.ZONE, "-D", "-r"], None),
    }
    remaining = list(names)
    for label, kind, address in local.RECORDS:
        lower = kind.lower()
        plan["publish-" + lower] = (service + "_namestore_cli", "service", [
            "-z", local.ZONE, "-a", "-n", label, "-t", kind, "-V", address, "-e", local.RECORD_LIFETIME,
        ], None)
        retries = []
        while remaining and remaining[0].startswith(f"cache-{label}-"):
            name = remaining.pop(0)
            require(name == f"cache-{label}-{len(retries) + 1}" and len(retries) < 128,
                    "unexpected or excessive local GNS cache attempts")
            retries.append(name)
        require(retries, "missing completed same-side GNS cache lookup")
        answer = (address + "\n").encode("ascii")
        args = ["--raw", "-T", "3 s", "-u", f"{label}.{local.ZONE}", "-t", kind]
        for name in retries:
            plan[name] = (service + "_client", "service", args, answer if name == retries[-1] else b"")
        plan["lookup-" + lower] = (client + "_client", "client", [
            "--raw", "-T", "3 s", "-u", f"{label}.{zone_key}", "-t", kind,
        ], answer)
    require(not remaining, "unexpected local GNS command")
    return plan


def check_database(checks, runtime, pid):
    witness = checks["namecache-sqlite-storage"]["observation"]
    require(witness.keys() == {"path", "device", "inode", "header"}
            and absolute(witness["path"]) == local.namecache_database(runtime)
            and isinstance(witness["device"], list) and len(witness["device"]) == 2
            and all(type(part) is int and part >= 0 for part in witness["device"])
            and type(witness["inode"]) is int and witness["inode"] > 0
            and witness["header"] == b"SQLite format 3\0".hex()
            and checks["namecache-opens-sqlite"]["observation"] == {**witness, "owned_pid": pid},
            "SQLite header or file descriptor is not bound to the original NAMECACHE")


def c_build_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    dirs = {stem: directory for directory, stem in STATISTICS_LIBRARIES}
    plugins = {}
    rows = list(reference["libraries"])
    for profile, descriptor in OPTIONAL_ACTORS.items():
        if profile in reference:
            rows.extend((*reference[profile]["libraries"], *reference[profile]["plugins"]))
            dirs.update({stem: directory for directory, stem in descriptor.libraries})
            plugins.update({"lib" + PurePosixPath(item).name + ".so": PurePosixPath(item).parent
                            for item in descriptor.plugins})
    mapped = {}
    for row in rows:
        path = absolute(row["path"])
        if path.name in plugins:
            folder = plugins[path.name]
            require(path.parent == prefix / PLUGIN_DIR and row["symlink"] is False, "wrong staged GNS plugin")
        else:
            stem, separator, suffix = path.name.partition(".so")
            require(separator and (not suffix or suffix.startswith(".")) and stem in dirs and path.parent == prefix / "lib"
                    and type(row["symlink"]) is bool, "wrong staged GNS library")
            folder = dirs[stem]
        if not row["symlink"]:
            ref = {"path": str(build / folder / path.name), "sha256": row["sha256"]}
            require(mapped.setdefault(str(path), ref) == ref, "conflicting staged GNS libraries")
    return mapped


def check_libraries(rows, staged, actor, *, require_loaded=True):
    known = {ref["sha256"] for ref in staged.values()}
    actual = {}
    for row in rows:
        path, sha = row["mapped_path"], row["artifact"]["sha256"]
        if Path(path).name.startswith("libgnunet") or sha in known:
            require(actor.startswith("c_") and path in staged and staged[path]["sha256"] == sha,
                    "GNS actor loaded an unbound official library: " + actor)
            actual[path] = staged[path]
    stems = {Path(path).name.split(".so", 1)[0] for path in actual}
    required = {UTIL_LIBRARY[1]} if require_loaded and actor.startswith("c_") else set()
    if require_loaded and actor == "c_namecache":
        required.add("libgnunet_plugin_namecache_sqlite")
    require(required <= stems, "GNS actor lacked required original C libraries: " + actor)
    return actual


def require_runtime(artifacts, report, row, direction, staged):
    client, service = local.DIRECTIONS[direction]
    commands, roles, configs = row["commands"], local.daemon_roles(direction), row["configurations"]
    names = [command["name"] for command in commands]
    runtime = absolute(row["runtime_root"])
    uid = row["owned_uid"]
    require(runtime.parent == PurePosixPath("/tmp") and runtime.name.startswith(local.RUNTIME_PREFIX)
            and type(uid) is int and uid > 0, "GNS runtime was not private and unprivileged")
    prelude = [*roles][:9] + list(SETUP) + list(roles)[9:]
    require(len(set(names)) == len(names) and names[:len(prelude)] == prelude and tuple(names[-2:]) == LOOKUPS,
            "wrong original GNS process order")
    pids = {command["name"]: command["pid"] for command in commands}
    require(all(type(pid) is int and pid > 0 for pid in pids.values())
            and len(set(pids.values())) == len(pids), "GNS actor PID alias")
    shots = [name for name in names if name not in roles]
    require(row["linux_image_capture"] == {"status": "matched", "matched": roles, "unobserved_one_shot": shots},
            "wrong original GNS image-capture scope")
    checks = {check["name"]: check for check in row["checks"]}
    require(len(checks) == len(row["checks"]) and all(check["passed"] is True for check in checks.values())
            and checks.keys() == local.CHECKS | {name + "-exit" for name in shots},
            "wrong private GNS observations")
    require(checks["local-cache-projection"]["observation"] == {"labels": [label for label, _, _ in local.RECORDS]},
            "wrong private GNS cache projection")
    for lookup in LOOKUPS:
        require(checks[lookup + "-original-gns-alive"]["observation"] == {"pid": pids["gns"]},
                "opposing GNS query did not retain the original resolver")
    check_database(checks, runtime, pids["namecache"])
    participants = report["participants"]
    config_root = absolute(commands[0]["argv"][2]).parent
    require(config_root.name == direction, "original GNS configuration is not direction-local")
    expected = local.local_configuration_sections(runtime, c_service=service == "c",
                                                     rust_helper=absolute(participants["rust_helper"]["path"]))
    for key, configuration in configs.items():
        raw = artifacts.observed(direction_ref(direction, configuration))
        require(raw == configuration_bytes(expected[key]), "private GNS configuration differs: " + key)
    stdout_refs = {command["name"]: direction_ref(direction, command_log(command, index, "stdout"))
                   for index, command in enumerate(commands, 1) if command["one_shot"]}

    def stdout(name):
        return artifacts.observed(stdout_refs[name])

    key = stdout("get-zone")
    require(PUBLIC_KEY.fullmatch(key) is not None, "wrong original public zone key")
    validate_transcript(stdout("list-private"))
    arguments = command_plan(names[len(prelude):-2], client, service, key[:-1].decode("ascii"))
    results, mapped, used = [], {}, set()
    for command in commands:
        name = command["name"]
        daemon = name in roles
        if daemon:
            actor, key, args = roles[name], {"arm": "arm", "client-arm": "client_arm"}.get(name, "service"), []
        else:
            actor, key, args, answer = arguments[name]
            require(answer is None or lookup_answers(stdout(name), official_c=actor == "c_client") == answer,
                    "wrong original GNS answer: " + name)
        used.add(actor)
        config = configs[key]
        participant = participants[actor]
        argv = [participant["path"], "-c", str(config_root / config["path"]), "-L", "ERROR", *args]
        require(command["argv"] == argv and command["configuration"] == config
                and command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is (not daemon) and successful(command)
                and (command.get("stop_signal") == "SIGTERM" and "timed_out" not in command
                     if daemon else "stop_signal" not in command and command.get("timed_out") is False)
                and not any(flag in command for flag in (
                    "launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                    "deferred_signals", "inherited_fds", "stdin",
                )), "wrong original GNS process, arguments or exit: " + name)
        exit_check = name + ("-graceful-exit" if daemon else "-exit")
        require(checks[exit_check]["observation"] == {"actual": 0, "expected": 0}, "invalid original GNS exit")
        if not daemon:
            require(all(phase not in command for phase in (*local.IMAGE_PHASES, "ready_images")),
                    "GNS one-shot command has unsupported live mapping proof")
            continue
        require(checks[name + "-owns-listener"]["observation"] == {"pid": command["pid"], "uid": uid},
                "wrong observed GNS listener owner: " + name)
        before, after = (command[phase] for phase in local.IMAGE_PHASES)
        require(before == after and before["argv"] == argv, "GNS mapped images or arguments changed during observation")
        binary, dependencies = check_images(artifacts, before, participant)
        mapped.update(check_libraries(before["mapped_files"][1:], staged, actor))
        results.append({"role": name, "argv": argv, "binary": binary,
                        "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                        "loaded_files_before": dependencies, "loaded_files_after": dependencies,
                        "exit_code": command["exit_code"], "termination": "exited"})
    return results, list(mapped.values()), used


def c_build_requirements(artifacts, receipt, report, reference):
    inputs = receipt["implementation_inputs"]
    version = check_reference(artifacts, receipt, report, reference)
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["build_targets_sha256"] == inputs["tools/reference/build_targets.py"]
            and reference["build_layout_sha256"] == inputs["tools/reference/layout.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "wrong reviewed GNS reference builder, targets or policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    require(build.name == "build", "wrong original GNS reference build tree")
    refs = command_refs(reference["commands"], ("meson-setup", "meson-build"), build.parent)
    refs += command_refs(reference["tool_versions"], ("meson-version", "compiler-version"), build.parent)
    setup, compile_argv = (row["argv"] for row in reference["commands"])
    meson, jobs = absolute(setup[0]), compile_argv[5]
    require(jobs.isascii() and jobs.isdecimal() and 1 <= int(jobs) <= 64, "wrong GNS reference build concurrency")
    descriptors = [actors for name, actors in OPTIONAL_ACTORS.items() if name in reference]
    executables = [*STATISTICS_TARGETS.values(),
                   *(target for actors in descriptors for target in actors.executables.values())]
    expected = build_commands(meson, build, source, prefix, int(jobs), executables,
                              plugins=[plugin for actors in descriptors for plugin in actors.plugins],
                              compile_targets=[target for actors in descriptors for target in actors.compile_targets],
                              published=receipt["schema"] == 2)
    require([row["argv"] for row in reference["commands"]] == [argv for _, argv in expected]
            and reference["tool_versions"][0]["argv"] == [str(meson), "--version"]
            and reference["tool_versions"][1]["argv"] ==
                [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong original GNS reference build commands or targets")
    libraries = str(prefix / "lib")
    require(reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libraries,
                                                 "DYLD_LIBRARY_PATH": libraries}, "wrong staged GNS C loader")
    generated = reference["generated_config"]
    stage = reference[local.REFERENCE_PROFILE]
    configs = stage["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and [absolute(config["path"]) for config in configs] == [build / path for path in C_ACTORS.generated_configs]
            and stage["artifacts"].keys() == C_ACTORS.executables.keys(), "wrong original GNS reference outputs")
    c_refs = {}
    for actor, target in C_TARGETS.items():
        role = actor.removeprefix("c_").replace("_", "-")
        binary = reference["artifacts"]["service"] if role == "statistics" else stage["artifacts"][role]
        staged = report["participants"][actor]
        require(staged == {"path": binary["path"], "sha256": binary["sha256"]}
                and absolute(staged["path"]) == prefix / target.install_dir / PurePosixPath(target.build_path).name
                and absolute(binary["built_path"]) == build / target.build_path,
                "wrong staged GNS reference executable: " + actor)
        c_refs[actor] = {"path": binary["built_path"], "sha256": binary["sha256"]}
    return [*refs, generated, *configs], c_refs, generated, version


def rust_build_requirements(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == local.RUST_LOG_TARGETS.keys(), "wrong native GNS Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "wrong native GNS lockfile")
    refs = [rust["compiler"]]
    for role, binary in local.RUST_BUILD_TARGETS.items():
        program, package, owner, source, features = binary
        target = NativeTarget(package, program, owner, source)
        actor, record = report["participants"][role], rust["actors"][role]
        directory = absolute(record["argv"][5])
        argv = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                "--target-dir", str(directory), "-p", package, "--bin", program]
        if features:
            argv.extend(("--no-default-features", "--features", ",".join(features)))
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(record["argv"] == argv and record["binary"] == actor
                and absolute(actor["path"]) == directory / "debug" / program
                and retained["sha256"] == log["sha256"], "wrong original GNS Cargo command or output: " + role)
        check_cargo(artifacts.observed(retained), actor, target, workspace, inputs)
        refs.append(log)
    return workspace, refs


def statistics_record(receipt):
    records = [ref for ref in receipt["build"]["inputs"]
               if PurePosixPath(ref["path"]).parts[-2:] == (WATCH_DIRECTION, "build-result.json")]
    expected = receipt["direction"] == WATCH_DIRECTION
    require(len(records) == int(expected), "missing, repeated or unrelated native STATISTICS build")
    return records[0] if expected else None


def build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, used):
    refs, c_refs, generated, version = c_build_requirements(artifacts, receipt, report, reference)
    workspace, rust_refs = rust_build_requirements(artifacts, receipt, report, reference, rust)
    refs.extend((*rust_refs, *mapped))
    direction = receipt["direction"]
    profile = WATCH_PROFILES[direction] if direction == WATCH_DIRECTION else None
    require((watch is not None) == (profile is not None), "wrong GNS build's STATISTICS WATCH direction")
    if watch is not None:
        original, watch_build = watch
        copy = report["statistics_watch_build"]
        require(original["sha256"] == copy["sha256"] and decode(artifacts.observed(copy)) == watch_build,
                "different captured and original STATISTICS WATCH build")
        refs.extend(watch_build_refs(receipt, report, rust, watch, workspace, "rust_statistics", profile))
    # The helper is configured, but ARM does not launch it in this case.
    active = sorted(used | {"rust_helper"})
    binaries = [report["participants"][actor] for actor in active]
    binaries.extend(c_refs[actor] for actor in active if actor in c_refs)
    native = "rust_service" if direction == WATCH_DIRECTION else "rust_client"
    return BuildRequirements(PROFILE, tuple(refs), tuple(binaries), rust["compiler"], rust["actors"][native]["argv"],
                             rust["host"], generated, version, watch[0] if watch is not None else None, profile)


def verify(root, receipt):
    direction = receipt["direction"]
    require(direction in local.DIRECTIONS and receipt["profile"] == PROFILE and receipt["adapter"] == ADAPTER
            and receipt["requirement"] == CASE and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed GNS slot")
    artifacts = Artifacts(root, receipt)
    require(PurePosixPath(receipt["observation"]["path"]).name == "result.json", "missing original GNS result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_row(report, direction)
    require(artifacts.by_path == retained_records(artifacts, report, row, direction), "wrong frozen GNS artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    record = statistics_record(receipt)
    watch = (record, decode(artifacts.read(record))) if record is not None else None
    processes, mapped, used = require_runtime(artifacts, report, row, direction, c_build_libraries(reference))
    require(receipt["processes"] == processes, "receipt differs from the original GNS daemon observations")
    validate_build(artifacts, receipt, build_requirements(artifacts, receipt, report, reference, rust, watch, mapped, used))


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
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"GNS evidence rejected: {error}")
