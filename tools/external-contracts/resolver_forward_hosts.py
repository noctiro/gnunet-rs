#!/usr/bin/env python3
"""Verify frozen Linux RESOLVER forward lookups through the original Unix stream."""

from __future__ import annotations

import argparse
import configparser
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
from typing import Callable

from statistics_watch_initial import (Artifacts, REVISION, bounded, build_input, check_reference,
                                      compiler_host, decode, require, sha)


ADAPTER = "resolver-forward-hosts-linux"
PROFILE = "resolver-private-unix-forward-hosts"
RUN_PROFILE = "forward-hosts"
RUN_KIND = "official-c-resolver-ipc"
BUILD_KIND = "resolver-native-rust-build"
BUILD_SCHEMA = 1
FIXTURE_INPUT = "tools/ci/reference/resolver.hosts"
FIXTURE_FILE = "hosts-fixture"
CONFIGURATION = "resolver.conf"
ROLES = ("resolver-service", "lookup-ipv4", "lookup-ipv6")
QUERIES = (("resolver-v4.test", "127.0.0.1"), ("resolver-v6.test", "::1"))
HOSTS = b"".join(f"{address} localhost {alias}\n".encode("ascii") for alias, address in QUERIES)
REFERENCE_ACTORS = {"c_client", "c_service"}


@dataclass(frozen=True)
class Profile:
    direction: str
    case: str
    participants: tuple[str, str, str]
    rust_actor: str
    package: str
    program: str

    @property
    def c_artifact(self):
        return "client" if self.direction == "C-to-Rust" else "service"


FORWARD = Profile("C-to-Rust", "resolver.forward-hosts:case:1", ("rust_service", "c_client", "c_client"),
                  "rust_service", "gnunet-service-resolver", "gnunet-service-resolver")
REVERSE = Profile("Rust-to-C", "resolver.forward-hosts:case:2", ("c_service", "rust_client", "rust_client"),
                  "rust_client", "gnunet-resolver-command", "gnunet-resolver")
PROFILES = {profile.direction: profile for profile in (FORWARD, REVERSE)}


@dataclass(frozen=True)
class Capture:
    name: str
    profile: str
    adapter: str
    roles: tuple[str, ...]
    directions: dict[str, Profile]
    extra_fixtures: tuple[str, ...]
    check_context: Callable
    check_query: Callable
    client_args: Callable
    check_stdout: Callable
    dns_exchanges: Callable


def absolute(value):
    path = PurePosixPath(value)
    require(path.is_absolute() and path.root == "/" and ".." not in path.parts and str(path) == value,
            "invalid original Linux path")
    return path


def successful(row):
    return type(row.get("exit_code")) is int and row["exit_code"] == 0


def check_build(artifacts, receipt, run, profile):
    build, inputs = receipt["build"], receipt["implementation_inputs"]
    c = decode(artifacts.observed({"path": "reference-build.json", "sha256": run["reference_receipt_sha256"]}))
    version = check_reference(artifacts, receipt, run, c)
    require(type(c.get("schema")) is int and c["schema"] == 1
            and c["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and c["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"],
            "reference build does not bind its selected builder and policy")
    c_root, prefix = absolute(c["build"]), absolute(c["prefix"])
    source = absolute(c["source"])
    commands = c["commands"] + c["tool_versions"]
    logs = {row["name"]: row for row in commands}
    require(len(commands) == 4 and logs.keys() == {"meson-setup", "meson-build", "meson-version", "compiler-version"},
            "official build or toolchain commands are incomplete")
    for name, row in logs.items():
        log = str(c_root.parent / (name + ".log"))
        require(successful(row) and row["log"] == log, "official build command or log does not match: " + name)
        build_input(build, {"path": log, "sha256": row["log_sha256"]})
    setup, compile = logs["meson-setup"]["argv"], logs["meson-build"]["argv"]
    c_role = profile.c_artifact
    c_program = "gnunet-resolver" if c_role == "client" else "gnunet-service-resolver"
    require(setup[1:4] == ["setup", str(c_root), str(source)] and "--prefix=" + str(prefix) in setup
            and compile[0] == setup[0] and compile[1:4] == ["compile", "-C", str(c_root)] and c_program in compile[4:]
            and logs["meson-version"]["argv"] == [setup[0], "--version"]
            and logs["compiler-version"]["argv"][-1:] == ["--version"], "wrong official Resolver build commands")
    resolver = c["resolver"]
    default, = resolver["generated_configurations"]
    require(default["path"] == str(c_root / "src/service/util/resolver.conf")
            and c["generated_config"]["path"] == str(c_root / "gnunet_private_config.h"),
            "wrong generated C configuration paths")
    build_input(build, default)
    generated = artifacts.read(build_input(build, c["generated_config"]))
    require([line for line in generated.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{version}"'.encode()], "wrong generated C reference version")

    c_actor, rust_actor = (run["participants"][role] for role in ("c_" + c_role, profile.rust_actor))
    c_binary = resolver["artifacts"][c_role]
    c_install, c_source = (("bin", "src/cli/util") if c_role == "client"
                           else ("lib/gnunet/libexec", "src/service/util"))
    require(c_actor == {"path": c_binary["path"], "sha256": c_binary["sha256"]}
            and c_binary["path"] == str(prefix / c_install / c_program)
            and c_binary["built_path"] == str(c_root / c_source / c_program),
            "the observed C executable is not the installed Resolver build output")
    binary_inputs = {"inputs": build["binaries"]}
    build_input(binary_inputs, c_actor)
    build_input(binary_inputs, {"path": c_binary["built_path"], "sha256": c_binary["sha256"]})
    build_input(binary_inputs, rust_actor)

    rust = decode(artifacts.read(build["receipt"]))
    require(type(rust.get("schema")) is int and rust["schema"] == BUILD_SCHEMA and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["binary"] == rust_actor and rust_actor["sha256"] != c_actor["sha256"]
            and rust["host"] == c["host"] == build["toolchain"]["host"]
            and rust["source_inputs"] == inputs and rust["source_revision"] == run["source_revision"]
            and re.fullmatch(r"[0-9a-f]{40}", run["source_revision"]) is not None
            and rust["argv"] == build["argv"], "the observed Rust executable is not the bound native build")
    workspace = absolute(rust["lockfile"]["path"]).parent
    require(rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]},
            "Rust build does not match the repository lockfile")
    compiler = build_input(build, rust["compiler"])
    require(compiler == build["toolchain"]["rustc"], "Rust compiler does not match the build toolchain")
    host = compiler_host(artifacts.read(compiler))
    args, program = rust["argv"], profile.program
    target = absolute(args[-2])
    require(args == ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", profile.package,
                     "--bin", program, "--target", host, "--target-dir", str(target), "--message-format=json"]
            and rust_actor["path"] == str(target / host / "debug" / program), "wrong native Resolver build command")
    build_input(build, rust["cargo_stderr"])
    events = [decode(line) for line in artifacts.read(build_input(build, rust["cargo_log"])).splitlines()]
    require(events and events[-1].get("reason") == "build-finished" and events[-1].get("success") is True,
            "Cargo did not finish the original production build")
    compiled = [event for event in events if event.get("reason") == "compiler-artifact"]
    for event in compiled:
        for value in (event["manifest_path"], event["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local Cargo build input")
    outputs = [event for event in compiled if event.get("executable") == rust_actor["path"]]
    require(len(outputs) == 1, "the native production Resolver target is absent or repeated")
    output, = outputs
    owner, target_info = workspace / "apps" / program, output["target"]
    require(output["fresh"] is False and output["profile"]["test"] is False
            and output["manifest_path"] == str(owner / "Cargo.toml") and target_info["src_path"] == str(owner / "src/main.rs")
            and target_info["name"] == program and target_info["kind"] == ["bin"], "wrong original Cargo target")
    return {row["path"]: row["sha256"] for row in c["libraries"]
            if absolute(row["path"]).parent == prefix / "lib" and Path(row["path"]).name.startswith("libgnunetutil.")}


def check_configuration(raw):
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(raw.decode("utf-8"))
    runtime = absolute(config["PATHS"]["gnunet_runtime_dir"])
    endpoint = str(runtime / "resolver.sock")
    require(runtime.parent == PurePosixPath("/tmp") and runtime.name.startswith("gn-resolver-")
            and len(endpoint.encode()) < 108, "wrong private runtime endpoint")
    require(set(config.sections()) == {"PATHS", "resolver"} and not config.defaults()
            and dict(config["PATHS"]) == dict.fromkeys(("gnunet_home", "gnunet_runtime_dir"), str(runtime))
            and dict(config["resolver"]) == {
                "unixpath": endpoint, "port": "0", "hostname": "127.0.0.1", "bindto": "127.0.0.1",
                "start_on_demand": "NO", "unix_match_uid": "YES", "unix_match_gid": "NO",
            }, "configuration does not isolate both Resolver actors to the selected Unix socket")
    return endpoint


def check_images(artifacts, epoch, expected):
    binary = epoch["binary"]
    files = epoch["mapped_files"]
    require(files and files[0]["artifact"] == binary and files[0]["mapped_path"] == expected["path"]
            and binary["sha256"] == expected["sha256"], "wrong originally mapped Resolver executable")
    seen, dependencies = set(), {}
    for index, item in enumerate(files):
        device, inode = item["device"], item["inode"]
        require(len(device) == 2 and all(type(value) is int and value >= 0 for value in device)
                and type(inode) is int and inode > 0, "invalid original mapped-file identity")
        identity = tuple(device), inode
        require(identity not in seen, "duplicate original mapped-file identity")
        seen.add(identity)
        absolute(item["mapped_path"])
        ref, digest = item["artifact"], item["artifact"]["sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None and ref["path"] == "runtime-images/" + digest,
                "invalid original mapped-file artifact path")
        # The gate hashes all process files; bind that closed set to the
        # observation rather than rereading potentially large executables.
        retained = artifacts.run_ref(ref)
        require(artifacts.by_path.get(retained["path"]) == digest, "original mapped file missing from raw artifacts")
        if index:
            dependencies[ref["path"]] = digest
    require(dependencies == epoch["loaded_files"], "original dependency inventory differs from its maps")
    return artifacts.run_ref(binary), {artifacts.run_ref({"path": path, "sha256": value})["path"]: value
                                       for path, value in dependencies.items()}


def check_actor(artifacts, command, process, participant, argv, config, before, after, roles):
    role = command["name"]
    service = role == roles[0]
    require(command["argv"] == process["argv"] == argv and command["configuration"] == config
            and command["owned_process_group"] is True and command["diagnostic"] is False
            and command["one_shot"] is (not service) and successful(command) and successful(process)
            and process["termination"] == "exited"
            and not any(command.get(flag) for flag in ("launch_failure", "interrupted", "timed_out", "forced_kill",
                                                     "forced_cleanup", "inherited_fds", "deferred_signals"))
            and command.get("stop_signal") == ("SIGTERM" if service else None), "unclean Resolver actor: " + role)
    require(before == after, "Resolver executable mappings changed between original observations")
    binary, loaded = check_images(artifacts, before, participant)
    require(binary == process["binary"] and process["binary_before"] == process["binary_after"] == binary["sha256"]
            and process["loaded_files_before"] == process["loaded_files_after"] == loaded,
            "receipt process differs from its original image observations")
    index = roles.index(role) + 1
    logs = []
    for channel in ("stdout", "stderr"):
        name = f"{index:02d}-{role}.{channel}"
        require(command[channel] == name, "uncorrelated Resolver actor log")
        logs.append(artifacts.observed({"path": name, "sha256": command[channel + "_sha256"]}))
    return logs[0]


def check_connection(query, command, service, uid, endpoint):
    original = query["original_connection"]
    sock = original["socket"]
    peer = sock["peer"]
    require(type(original["client_pid"]) is int and original["client_pid"] == command["pid"]
            and type(sock["fd"]) is int and sock["fd"] >= 0 and type(sock["inode"]) is int and sock["inode"] > 0
            and sock["path"] == endpoint and type(peer["pid"]) is int and peer["pid"] == service["pid"]
            and type(peer["uid"]) is int and peer["uid"] == uid and type(peer["gid"]) is int and peer["gid"] >= 0,
            "the original client socket does not identify the owned Resolver service")
    return original["images_before"], original["images_after"]


def check_rust_service(stdout, checks, query_count, dns_exchanges):
    lines = stdout.splitlines()
    require(len(lines) == 2 and lines[0] == b"READY resolver" and lines[1].startswith(b"STOPPED Report {")
            and lines[1].endswith(b" }"), "missing original Rust Resolver readiness or stop report")
    pairs = re.findall(rb"\b([a-z_]+): ([0-9]+)\b", lines[1])
    counters = dict(pairs)
    actual = {name: int(counters.get(name.encode(), -1)) for name in ("requests", "udp_sends", "dns_results")}
    require(len(counters) == len(pairs) and actual["requests"] == query_count
            and checks["rust-service-handled-ipc-requests"]["observation"] == actual,
            "original Rust Resolver report does not account for both IPC requests")
    if dns_exchanges:
        require(actual["udp_sends"] >= dns_exchanges and actual["dns_results"] >= query_count
                and checks["rust-service-sent-and-processed-dns"]["observation"] == actual,
                "original Rust Resolver report does not account for the PTR exchange")
    else:
        require(actual["udp_sends"] == actual["dns_results"] == 0
                and checks["hosts-required-no-upstream-dns"]["observation"] == actual,
                "original Rust Resolver report did not handle the hosts lookups without external DNS")


def capture_directions(run, capture):
    require(type(run.get("schema")) is int and run["schema"] == 1 and run["kind"] == RUN_KIND
            and run["status"] == "passed" and run["reference_profile"] == "resolver", "wrong original Resolver capture")
    captured = run.get("captured_profiles")
    require(isinstance(captured, list) and capture.name in captured, "selected Resolver profile was not captured")
    cases = run["directions"]
    require(isinstance(cases, dict) and cases and cases.keys() <= capture.directions.keys()
            and all(row["status"] == "passed" and row["profiles"][capture.name]["status"] == "passed"
                    for row in cases.values()), "invalid set of successful Resolver directions")
    participants = REFERENCE_ACTORS | {capture.directions[direction].rust_actor for direction in cases}
    require(run["participants"].keys() == participants, "wrong original Resolver participants")
    return tuple(direction for direction in capture.directions if direction in cases)


def verify_capture(root, receipt, capture):
    direction = receipt["direction"]
    profile = capture.directions[direction]
    require(type(receipt["schema"]) is int and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
            or receipt["schema"] == 2 and "published_reference" in receipt)
            and (receipt["requirement"], receipt["profile"], receipt["adapter"], receipt["build"]["profile"])
            == (profile.case, capture.profile, capture.adapter, capture.profile), "wrong Resolver case, profile, or reference")
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original Resolver result")
    run = decode(artifacts.read(receipt["observation"]))
    require(direction in capture_directions(run, capture), "receipt direction was not captured")
    network = run["private_network"]
    namespace = network["before"]
    require(network.keys() == {"before", "after"} and namespace == network["after"]
            and namespace.keys() == {"parent_netns", "netns"}
            and all(type(value) is int and value > 0 for value in namespace.values())
            and namespace["parent_netns"] != namespace["netns"], "missing stable private loopback network")
    hosts = run["hosts"]
    require(hosts["path"] == "/etc/hosts" and hosts["artifact"]["path"] == FIXTURE_FILE
            and hosts["sha256"] == hosts["artifact"]["sha256"] == receipt["implementation_inputs"][FIXTURE_INPUT]
            and artifacts.observed(hosts["artifact"]) == HOSTS, "wrong original Resolver hosts fixture")
    capture.check_context(artifacts, receipt["implementation_inputs"], run, namespace)
    c_libraries = check_build(artifacts, receipt, run, profile)
    artifacts.run /= direction + "/" + capture.name

    case = run["directions"][direction]["profiles"][capture.name]
    commands, processes = case["commands"], receipt["processes"]
    by_role = {row["role"]: row for row in processes}
    pids = [row["pid"] for row in commands]
    require(case["status"] == "passed" and case["cleanup_errors"] == []
            and tuple(row["name"] for row in commands) == capture.roles and len(set(pids)) == len(capture.roles)
            and all(type(pid) is int and pid > 0 for pid in pids) and len(processes) == len(capture.roles)
            and by_role.keys() == set(capture.roles), "wrong Resolver client/service topology or cleanup")
    service, *clients = commands
    checks = {row["name"]: row for row in case["checks"]}
    require(len(checks) == len(case["checks"]) and all(check["passed"] is True for check in checks.values())
            and {"hosts-input-unchanged-before-start", "hosts-input-unchanged-before-query",
                 "hosts-input-unchanged-after-stop", "resolver-service-listening", "resolver-service-graceful-exit",
                 "resolver-service-stopped-on-request", "configuration-unchanged", "socket-removed",
                 "resolver-service-matching-ready-and-pre-stop-images"} <= checks.keys(), "missing original lifecycle checks")
    owner = checks["resolver-service-owns-listener"]["observation"]
    require(type(owner["pid"]) is int and owner["pid"] == service["pid"]
            and type(owner["uid"]) is int and owner["uid"] > 0, "private listener is not owned by the unprivileged Resolver")
    require(checks["resolver-service-graceful-exit"]["observation"] == {"actual": 0, "expected": 0},
            "the original Resolver service did not exit gracefully")
    configuration = case["configuration"]
    require(configuration["path"] == CONFIGURATION, "wrong Resolver configuration artifact name")
    endpoint = check_configuration(artifacts.observed(configuration))
    original_config = absolute(service["argv"][2])
    require(original_config.parts[-3:] == (direction, capture.name, CONFIGURATION), "wrong original Resolver configuration path")
    common = ["-c", str(original_config), "-L", "ERROR"]
    queries = case["queries"]
    require(len(queries) == len(clients), "wrong set of original IPv4 and IPv6 lookups")
    observations = [(service, None, service["ready_images"], service["pre_stop_images"])]
    for query, client in zip(queries, clients):
        role = client["name"]
        require(query["command"] == role and checks[role + "-exit"]["observation"] == {"actual": 0, "expected": 0},
                "frozen query does not match its normal Resolver command")
        capture.check_query(query, role, checks)
        before, after = check_connection(query, client, service, owner["uid"], endpoint)
        observations.append((client, query, before, after))

    for (command, query, before, after), actor in zip(observations, profile.participants):
        participant = run["participants"][actor]
        role = command["name"]
        argv = [participant["path"], *common, *([] if query is None else capture.client_args(query))]
        stdout = check_actor(artifacts, command, by_role[role], participant, argv, configuration, before, after, capture.roles)
        if actor.startswith("c_"):
            require(any(c_libraries.get(row["mapped_path"]) == row["artifact"]["sha256"]
                        for row in before["mapped_files"][1:]), "original C actor did not map official libgnunetutil")
        if query is not None:
            capture.check_stdout(stdout, query)
        elif actor == "rust_service":
            check_rust_service(stdout, checks, len(queries), capture.dns_exchanges(queries))


def check_forward_query(query, role, checks):
    require((query["alias"], query["address"]) == QUERIES[ROLES.index(role) - 1]
            and checks[role + "-answer"]["observation"] == {"alias": query["alias"], "expected": query["address"]},
            "frozen query does not match its normal Resolver command")


def check_forward_stdout(stdout, query):
    address, newline, tail = stdout.partition(b"\n")
    require(newline and not tail and 0 < len(address) <= 45
            and ipaddress.ip_address(address.decode("ascii")) == ipaddress.ip_address(query["address"]),
            "original client output is not the expected single hosts address")


HOSTS_CAPTURE = Capture(RUN_PROFILE, PROFILE, ADAPTER, ROLES, PROFILES, (), lambda *args: None,
                        check_forward_query, lambda query: [query["alias"]], check_forward_stdout, lambda _: 0)


def verify(root, receipt):
    verify_capture(root, receipt, HOSTS_CAPTURE)


def receipt_main(capture, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = bounded(args.receipt)
        verify_capture(args.evidence_root, decode(raw), capture)
        print(json.dumps({"receipt_sha256": sha(raw), "semantic_verdict": "pass"}))
    except (OSError, ValueError, KeyError, TypeError, IndexError, configparser.Error) as error:
        raise SystemExit(f"Resolver {capture.name} evidence rejected: {error}") from error


if __name__ == "__main__":
    receipt_main(HOSTS_CAPTURE, __doc__)
