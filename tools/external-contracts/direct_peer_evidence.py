#!/usr/bin/env python3
"""Check the original builds, process epochs and CORE exchange of a peer slot."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import shlex

from arm_lifecycle_build import BuildRequirements, NativeTarget, check_cargo, command_refs, validate_build
from reference.build_targets import (
    CORE_LIBRARY, OPTIONAL_ACTORS, PLUGIN_DIR, STATISTICS_LIBRARIES, STATISTICS_TARGETS,
    TRANSPORT_APPLICATION_LIBRARY, build_commands,
)
from reference.daemon_compare.peer_topology import CASES, C_START_ORDER, Transport
from reference.layout import CONFIG_HEADER, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY
from resolver_forward_hosts import absolute, successful
from retained_linux_images import RetainedLinuxImages
from statistics_watch_initial import Artifacts, PUBLISHED_BUILD, REVISION, bounded, check_reference, decode, require, sha


REQUIREMENTS = {Transport.TCP: "tcp.handshake-stream:case:1", Transport.UDP: "communicator.udp:case:1"}
PROBE_ROLE = "c_core_peer_client"
PROBE_NAME = "core-peer-client"
PROBE_BUILD = "c-core-peer-client/build-result.json"
PROBE_SOURCES = ("tools/reference/core_peer_client.c", "tools/reference/build_core_peer_client.py",
                 "tools/reference/build_api_probe.py")
PROBE_LIBRARIES = tuple(stem for _, stem in (CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY, UTIL_LIBRARY))
CHECKPOINTS = ("ready_images", "pre_stop_images")
RUST_TARGETS = {
    "rust_node": NativeTarget("gnunet-node", "gnunet-node", "apps/gnunet-node", "src/main.rs"),
    "rust_hello": NativeTarget("gnunet-hello-cli", "gnunet-hello", "apps/gnunet-hello", "src/main.rs"),
}
LIVE_ACTORS = {"rust-node": "rust_node", **{f"c-{name}": f"c_{name}" for name in C_START_ORDER},
               "c-core-probe": PROBE_ROLE, "rust-core-probe": PROBE_ROLE}
DIALERS = {"C-to-Rust": "c", "Rust-to-C": "rust"}
SHA256 = re.compile(r"[0-9a-f]{64}")


def c_targets(official):
    return ({"c_" + name.replace("-", "_"): (name, target) for name, target in official.executables.items()}
            | {"c_statistics": ("service", STATISTICS_TARGETS["service"])})


@dataclass(frozen=True)
class Selection:
    transport: Transport
    family: int
    direction: str

    def __post_init__(self):
        require(isinstance(self.transport, Transport) and type(self.family) is int and self.family in (4, 6)
                and self.direction in DIALERS, "unknown reviewed direct peer slot")

    @property
    def official(self):
        return OPTIONAL_ACTORS[self.transport.profile]

    @property
    def profile(self):
        return f"{self.transport}-private-linux-ipv{self.family}-peer"

    @property
    def name(self):
        return f"ipv{self.family}-{DIALERS[self.direction]}-dials"

    @property
    def identity(self):
        return {"requirement": REQUIREMENTS[self.transport], "profile": self.profile, "direction": self.direction,
                "adapter": f"peer-{self.transport}-linux"}

    @classmethod
    def from_receipt(cls, receipt, transport):
        selection = next((cls(transport, family, receipt["direction"]) for family in (4, 6)
                          if receipt["profile"] == f"{transport}-private-linux-ipv{family}-peer"), None)
        require(selection is not None and all(receipt[key] == value for key, value in selection.identity.items())
                and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                     or receipt["schema"] == 2 and "published_reference" in receipt), "wrong reviewed direct peer slot")
        return selection


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_records(report, selection):
    actors, cases, network = (report[key] for key in ("participants", "cases", "network"))
    transport = selection.transport
    require(type(report["schema"]) is int and report["schema"] == 1 and report["kind"] == transport.comparison_kind
            and report["reference_profile"] == transport.profile and "failure" not in report and "blockers" not in report
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"])
            and actors.keys() == c_targets(selection.official).keys() | RUST_TARGETS.keys() | {PROBE_ROLE}
            and all(ref.keys() == {"path", "sha256"} and absolute(ref["path"]) and SHA256.fullmatch(ref["sha256"])
                    for ref in actors.values())
            and all(len({ref[key] for ref in actors.values()}) == len(actors) for key in ("path", "sha256"))
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and network.keys() == {"parent_netns", "netns"}
            and all(type(inode) is int and inode > 0 for inode in network.values())
            and network["netns"] != network["parent_netns"], f"invalid original private {transport.upper()} peer run")
    require(selection.name in cases and cases.keys() <= CASES.keys(), "missing reviewed direct peer case")
    statuses = {row["status"] for row in cases.values()}
    row = cases[selection.name]
    require(row["status"] == "passed" and statuses <= {"passed", "failed"} and "failure" not in row
            and (row["family"], row["dialer"]) == CASES[selection.name]
            and report["status"] == ("failed" if "failed" in statuses else "passed"),
            "selected direct peer topology did not complete")
    identities = [peer["peer"] for case in cases.values() if case["status"] == "passed"
                  for peer in case["peers"].values()]
    require(len(identities) == 2 * sum(case["status"] == "passed" for case in cases.values())
            and len(set(identities)) == len(identities), "peer identity reused between original cases")
    return row


def retained_records(artifacts, report, row, selection, replay):
    probe = report["c_client_build"]
    require(probe["path"] == PROBE_BUILD, "wrong original public CORE peer probe receipt")
    references = [reference_record(report), probe, *report["rust_build"].values()]
    run_dir = artifacts.root / artifacts.run
    for ref in replay(run_dir / selection.name, selection.name, row, report, images=RetainedLinuxImages(run_dir)):
        path = Path(ref["path"])
        require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == ref["path"],
                "invalid original peer case artifact path")
        references.append({**ref, "path": f"{selection.name}/{ref['path']}"})
    for command in row["commands"]:
        if command["name"] in LIVE_ACTORS:
            for phase in CHECKPOINTS:
                references.extend(item["artifact"] for item in command[phase]["mapped_files"])
    result = {}
    for original in references:
        ref = artifacts.run_ref(original)
        require(result.setdefault(ref["path"], ref["sha256"]) == ref["sha256"], "conflicting peer case artifacts")
    return result


def staged_libraries(reference, selection):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    official = selection.official
    required = {stem: directory for directory, stem in (*STATISTICS_LIBRARIES, *official.libraries)}
    plugins = {f"lib{path.name}.so": path.parent for path in map(Path, official.plugins)}
    peer = reference[selection.transport.profile]
    mapped, available, aliases = {}, set(), {}
    for row in (*reference["libraries"], *peer["libraries"], *peer["plugins"]):
        path = absolute(row["path"])
        stem, suffix = path.name.split(".so", 1)
        is_plugin = path.name in plugins
        source = plugins[path.name] if is_plugin else required[stem]
        require(path.parent == prefix / (PLUGIN_DIR if is_plugin else "lib")
                and (not suffix or suffix.startswith(".")) and type(row["symlink"]) is bool
                and (not is_plugin or not row["symlink"]), "wrong staged official peer library or plugin")
        require(aliases.setdefault(str(path), row["sha256"]) == row["sha256"], "conflicting staged peer library")
        if not row["symlink"]:
            available.add(path.name if is_plugin else stem)
            mapped[str(path)] = {"path": str(build / source / path.name), "sha256": row["sha256"]}
    require(available == required.keys() | plugins.keys(), "incomplete staged direct peer library set")
    return mapped, aliases, plugins.keys()


def project_processes(artifacts, row, selection, staged, plugins):
    official_digests = {ref["sha256"] for ref in staged.values()}
    processes, loaded = {}, {}
    for command in row["commands"]:
        role = command["name"]
        actor = LIVE_ACTORS.get(role)
        if actor is None:
            continue
        before, after = (command[phase] for phase in CHECKPOINTS)
        argv = command["argv"]
        expected_status = selection.transport.c_stop_status if role == "c-communicator" else 0
        status = command["exit_code"]
        # The transport replayer already checked the original stop signal,
        # cleanup and absence of a timeout or forced retirement.
        require(role not in processes and before == after and before["argv"] == argv
                and type(status) is int and status == expected_status,
                "wrong direct peer process epoch: " + role)
        binary = artifacts.run_ref(before["binary"])
        dependencies = {artifacts.run_ref({"path": path, "sha256": digest})["path"]: digest
                        for path, digest in before["loaded_files"].items()}
        original = set()
        for item in before["mapped_files"][1:]:
            path, digest = item["mapped_path"], item["artifact"]["sha256"]
            if Path(path).name.startswith("libgnunet") or digest in official_digests:
                require(actor != "rust_node" and path in staged and staged[path]["sha256"] == digest,
                        "unbound originally mapped peer library: " + path)
                loaded[path] = staged[path]
                name = Path(path).name
                original.add(name if name in plugins else name.split(".so", 1)[0])
        expected = (set(PROBE_LIBRARIES) if actor == PROBE_ROLE else
                    set() if actor == "rust_node" else {UTIL_LIBRARY[1]})
        require(expected <= original and original & plugins ==
                (plugins if actor == "c_peerstore" else set()), "missing or unrelated direct peer process library: " + role)
        processes[role] = {"role": role, "argv": argv, "binary": binary,
                           "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                           "loaded_files_before": dependencies, "loaded_files_after": dependencies,
                           "exit_code": status, "termination": "exited"}
    require(processes.keys() == LIVE_ACTORS.keys(), "incomplete direct peer process coverage")
    return list(processes.values()), list(loaded.values())


def check_rust_build(artifacts, receipt, report, reference, rust, selection):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1
            and rust["kind"] == f"local-peer-{selection.transport}-rust-build"
            and successful(rust) and rust["source_revision"] == report["source_revision"]
            and rust["source_inputs"] == inputs and rust["host"] == reference["host"]
            and rust["host"]["system"] == "Linux" and rust["actors"].keys() == RUST_TARGETS.keys(),
            "wrong original native Rust direct peer build")
    workspace = absolute(rust["lockfile"]["path"]).parent
    compiler = absolute(rust["compiler"]["path"])
    require(compiler.name == "rustc-info.txt" and rust["lockfile"] == {
        "path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"],
    }, "wrong native peer compiler or lockfile record")
    refs = [rust["compiler"]]
    for role, target in RUST_TARGETS.items():
        record, actor = rust["actors"][role], report["participants"][role]
        directory = absolute(record["argv"][5])
        log, retained = record["cargo_log"], report["rust_build"][role]
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(directory), "-p", target.package, "--bin", target.program]
                and record["binary"] == actor and absolute(actor["path"]) == directory / "debug" / target.program
                and absolute(log["path"]) == compiler.parent.parent / f"bin-{target.program}.jsonl"
                and retained == {"path": f"{target.program}.cargo.jsonl", "sha256": log["sha256"]},
                "wrong native Rust peer actor, command or Cargo log: " + role)
        check_cargo(artifacts.observed(retained), actor, target, workspace, inputs)
        refs.append(log)
    return workspace, refs


def check_probe(report, reference, probe, workspace, public, implementation, aliases, loaded):
    actor = report["participants"][PROBE_ROLE]
    path = absolute(actor["path"])
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    require(type(probe["schema"]) is int and probe["schema"] == 1 and probe["kind"] == f"local-{PROBE_NAME}-build"
            and probe["status"] == "passed" and "failure" not in probe and probe["executable"] == actor
            and path.parts[-2:] == ("c-core-peer-client", PROBE_NAME)
            and probe["reference_receipt"] == {
                "path": str(build.parent / "build-result.json"), "sha256": report["reference_receipt_sha256"],
            }, "wrong original public CORE peer probe build")
    rows, flags = probe["commands"], reference["build_environment"]
    refs = command_refs(rows, ("compiler-version", "compile"), path.parent)
    tool = shlex.split(flags.get("CC", "cc"))
    compiler = absolute(probe["compiler"]["path"])
    command = [str(compiler), *tool[1:]]
    require(compiler.name == Path(tool[0]).name and rows[0]["argv"] == [*command, "--version"],
            "wrong original C CORE peer probe compiler")
    libdir = prefix / "lib"
    libraries = [str(libdir / (stem + ".so")) for stem in PROBE_LIBRARIES]
    inputs = {str(workspace / name): implementation[name] for name in PROBE_SOURCES}
    inputs[public["path"]] = public["sha256"]
    inputs.update((path, aliases[path]) for path in libraries)
    require(probe["inputs"] == inputs and all(any(ref["sha256"] == aliases[path] and
            Path(ref["path"]).name.split(".so", 1)[0] == stem for ref in loaded)
            for stem, path in zip(PROBE_LIBRARIES, libraries)), "wrong original C CORE peer probe link inputs")
    argv = [*command, *shlex.split(flags.get("CFLAGS", "")), "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE",
            "-Wall", "-Wextra", "-Werror", "-I" + str(absolute(public["path"]).parent), "-I" + str(source / "src/include"),
            *shlex.split(flags.get("CPPFLAGS", "")), str(workspace / PROBE_SOURCES[0]),
            *shlex.split(flags.get("LDFLAGS", "")), "-Xlinker", "-rpath", "-Xlinker", str(libdir),
            "-Xlinker", "-rpath-link", "-Xlinker", str(libdir), *libraries, "-o", str(path)]
    require(rows[1]["argv"] == argv, "wrong actual C CORE peer probe link command")
    return refs


def build_requirements(artifacts, receipt, report, reference, rust, selection, aliases, mapped):
    version = check_reference(artifacts, receipt, report, reference)
    hashes = {"builder": "tools/reference/build_reference.py", "build_targets": "tools/reference/build_targets.py",
              "build_layout": "tools/reference/layout.py", "reference_policy": "spec/gnunet/compatibility-policy.json"}
    inputs = receipt["implementation_inputs"]
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and all(reference[f"{field}_sha256"] == inputs[path] for field, path in hashes.items()),
            "wrong reviewed direct peer C builder, layout, targets or policy")
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    commands, tools = reference["commands"], reference["tool_versions"]
    refs = command_refs(commands, ("meson-setup", "meson-build"), build.parent)
    refs.extend(command_refs(tools, ("meson-version", "compiler-version"), build.parent))
    setup, compile = (row["argv"] for row in commands)
    require(re.fullmatch(r"[1-9][0-9]?", compile[5]) and int(compile[5]) <= 64, "invalid original C build jobs")
    official, targets = selection.official, c_targets(selection.official)
    (_, expected_setup), (_, expected_compile) = build_commands(
        setup[0], build, source, prefix, compile[5], (target for _, target in targets.values()),
        plugins=official.plugins, published=reference["kind"] == PUBLISHED_BUILD)
    lib = str(prefix / "lib")
    require(setup == expected_setup and compile[:6] == expected_compile[:6]
            and set(expected_compile[6:]) <= set(compile[6:]) and tools[0]["argv"] == [setup[0], "--version"]
            and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"]
            and reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": lib,
                                                     "DYLD_LIBRARY_PATH": lib}, "wrong original direct peer C build or tools")
    generated = reference["generated_config"]
    peer = reference[selection.transport.profile]
    configurations = peer["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER and
            [absolute(ref["path"]) for ref in configurations] == [build / name for name in official.generated_configs],
            "wrong original direct peer C generated inputs")
    public = next(ref for ref in configurations if absolute(ref["path"]) == build / PUBLIC_CONFIG_HEADER)
    binaries = list(report["participants"].values())
    for actor, (role, target) in targets.items():
        record = (reference if actor == "c_statistics" else peer)["artifacts"][role]
        participant = report["participants"][actor]
        original = build / target.build_path
        require(participant == {"path": record["path"], "sha256": record["sha256"]}
                and absolute(record["built_path"]) == original
                and absolute(record["path"]) == prefix / target.install_dir / original.name,
                "wrong original staged or built official peer actor: " + actor)
        binaries.append({"path": str(original), "sha256": record["sha256"]})
    workspace, rust_refs = check_rust_build(artifacts, receipt, report, reference, rust, selection)
    probe = decode(artifacts.observed(report["c_client_build"]))
    probe_refs = check_probe(report, reference, probe, workspace, public, inputs, aliases, mapped)
    refs.extend([generated, *configurations, *rust_refs, *probe_refs, *mapped])
    return BuildRequirements(selection.profile, tuple(refs), tuple(binaries), rust["compiler"],
                             rust["actors"]["rust_node"]["argv"], rust["host"], generated, version, None, None)


def project(artifacts, receipt, report, row, selection, reference, rust):
    staged, aliases, plugins = staged_libraries(reference, selection)
    processes, mapped = project_processes(artifacts, row, selection, staged, plugins)
    requirements = build_requirements(artifacts, receipt, report, reference, rust, selection, aliases, mapped)
    return processes, requirements


def verify(root, receipt, transport, replay):
    selection = Selection.from_receipt(receipt, transport)
    artifacts = Artifacts(root, receipt)
    require(Path(receipt["observation"]["path"]).name == "result.json", "missing original direct peer comparison result")
    report = decode(artifacts.read(receipt["observation"]))
    row = run_records(report, selection)
    require(artifacts.by_path == retained_records(artifacts, report, row, selection, replay),
            "wrong frozen direct peer case artifact set")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, requirements = project(artifacts, receipt, report, row, selection, reference, rust)
    require(receipt["processes"] == processes, "receipt differs from the original direct peer observations")
    validate_build(artifacts, receipt, requirements)


def main(transport, replay):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    raw = bounded(args.receipt)
    verify(args.evidence_root, decode(raw), transport, replay)
    print(f'{{"receipt_sha256": "{sha(raw)}", "semantic_verdict": "pass"}}')


def cli(transport, replay):
    try:
        main(transport, replay)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"{transport.upper()} peer evidence rejected: {error}")
