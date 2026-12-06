#!/usr/bin/env python3
"""Verify manual NAT registration across private Linux Unix service epochs."""

import argparse
from pathlib import Path, PurePosixPath
import re
import shlex
from typing import NamedTuple

from arm_lifecycle_build import BuildRequirements, NativeTarget, check_cargo, command_refs, validate_build
from reference.build_targets import OPTIONAL_ACTORS, STATISTICS_LIBRARIES, STATISTICS_TARGETS, build_commands
from reference.daemon_compare import nat_contract as contract
from reference.daemon_compare import nat_observation as observation
from reference.layout import CONFIG_HEADER
from resolver_forward_hosts import successful
from statistics_watch_initial import Artifacts, GIT_BUILD, PUBLISHED_BUILD, REVISION, bounded, check_reference, decode, sha


BUILD_KIND = "local-nat-manual-ipv4-rust-build"
RUST_TARGETS = {
    role: NativeTarget(program + "-cli" if role == "rust_client" else program, program,
                       str(PurePosixPath(manifest).parent), "src/main.rs")
    for role, (_, program, manifest) in contract.RUST_TARGETS.items()
}
C_ACTORS = OPTIONAL_ACTORS[contract.PROFILE]
absolute, require = observation.absolute, observation.require


class ReviewedCase(NamedTuple):
    comparison: str
    requirement: str
    profile: str
    adapter: str

    @property
    def record_prefix(self):
        return self.adapter.removesuffix("-linux")


REVIEWED_CASES = {
    comparison: ReviewedCase(comparison, f"nat.manual-{family}-registration:case:1",
                             f"nat-private-unix-manual-{family}", f"nat-manual-{family}-linux")
    for comparison, family in ((contract.PROFILE, "ipv4"), (contract.IPV6_PROFILE, "ipv6"))
}
CASE_BY_PROFILE = {case.profile: case for case in REVIEWED_CASES.values()}


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def retained_records(artifacts, report, direction, comparison):
    logs = report["rust_build"]
    require(logs.keys() == RUST_TARGETS.keys() and all(
        logs[role]["path"] == target.program + ".cargo.jsonl" for role, target in RUST_TARGETS.items()
    ), "wrong retained Cargo logs")
    row = report["directions"][direction]
    refs = (reference_record(report), *logs.values(), *observation.retained_references(row, direction, profile=comparison))
    result = {}
    for ref in refs:
        bound = artifacts.run_ref(ref)
        require(result.setdefault(bound["path"], bound["sha256"]) == bound["sha256"],
                "conflicting retained artifacts")
    return result


def c_build(artifacts, receipt, report, reference, *, profile=contract.PROFILE):
    version = check_reference(artifacts, receipt, report, reference)
    inputs = receipt["implementation_inputs"]
    require(type(reference["schema"]) is int and reference["schema"] == 1 and all(
        reference[field] == inputs[path] for field, path in {
            "builder_sha256": "tools/reference/build_reference.py",
            "build_targets_sha256": "tools/reference/build_targets.py",
            "build_layout_sha256": "tools/reference/layout.py",
            "reference_policy_sha256": "spec/gnunet/compatibility-policy.json",
        }.items()
    ), "wrong official builder, targets, layout or policy")
    build, source, prefix = (absolute(reference[key]) for key in ("build", "source", "prefix"))
    require(build.name == "build", "wrong original C build directory")
    commands, tools = (reference[key] for key in ("commands", "tool_versions"))
    refs = command_refs(commands, ("meson-setup", "meson-build"), build.parent)
    refs += command_refs(tools, ("meson-version", "compiler-version"), build.parent)
    meson, jobs = absolute(commands[0]["argv"][0]), commands[1]["argv"][5]
    require(re.fullmatch(r"[1-9][0-9]*", jobs) is not None, "invalid Meson job count")
    selected = [value for key, value in OPTIONAL_ACTORS.items() if key in reference]
    executables = [*STATISTICS_TARGETS.values(), *(actor for item in selected for actor in item.executables.values())]
    expected = build_commands(meson, build, source, prefix, int(jobs), executables,
                              plugins=[plugin for item in selected for plugin in item.plugins],
                              compile_targets=[target for item in selected for target in item.compile_targets],
                              published=receipt["schema"] == 2)
    require([row["argv"] for row in commands] == [argv for _, argv in expected]
            and tools[0]["argv"] == [str(meson), "--version"]
            and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong official Meson invocation or targets")
    libdir = str(prefix / "lib")
    require(reference["runtime_environment"] == {
        "GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libdir, "DYLD_LIBRARY_PATH": libdir,
    }, "wrong original C loader prefix")

    stage = reference[profile]
    official = OPTIONAL_ACTORS[profile]
    generated, configs = reference["generated_config"], stage["generated_configurations"]
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and [absolute(item["path"]) for item in configs] == [build / name for name in official.generated_configs]
            and stage["artifacts"].keys() == official.executables.keys() and stage["plugins"] == [],
            "wrong official NAT build outputs")
    originals = {}
    for name, target in official.executables.items():
        record = stage["artifacts"][name]
        actor = "c_" + name
        built = build / target.build_path
        require(absolute(record["built_path"]) == built
                and absolute(record["path"]) == prefix / target.install_dir / built.name
                and report["participants"][actor] == {key: record[key] for key in ("path", "sha256")},
                "wrong built or staged NAT executable: " + actor)
        originals[actor] = {"path": str(built), "sha256": record["sha256"]}

    staged = {}
    for records, families in ((reference["libraries"], STATISTICS_LIBRARIES), (stage["libraries"], official.libraries)):
        directories = {stem: name for name, stem in families}
        seen, digests, aliases = set(), set(), []
        for record in records:
            path, digest = absolute(record["path"]), record["sha256"]
            stem, shared, suffix = path.name.partition(".so")
            require(path.parent == prefix / "lib" and stem in directories and shared
                    and (not suffix or re.fullmatch(r"(?:\.[0-9]+)+", suffix))
                    and path not in seen and observation.hex_value(digest) and type(record["symlink"]) is bool,
                    "invalid staged C library")
            seen.add(path)
            if record["symlink"]:
                aliases.append((stem, digest))
            else:
                digests.add((stem, digest))
                staged[str(path)] = {"path": str(build / directories[stem] / path.name), "sha256": digest}
        require({stem for stem, _ in digests} == directories.keys() and set(aliases) <= digests,
                "missing original C library or mismatched staged alias")
    return [*refs, generated, *configs], originals, staged, generated, version


def rust_build(artifacts, receipt, report, reference, rust, active, *, targets=RUST_TARGETS,
               build_kind=BUILD_KIND, build_dir="nat-manual-ipv4"):
    inputs = receipt["implementation_inputs"]
    workspace = absolute(report["workspace"])
    compiler = absolute(rust["compiler"]["path"])
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == build_kind
            and successful(rust) and rust["source_inputs"] == inputs and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == targets.keys()
            and rust["lockfile"] == {"path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]}
            and compiler.parts[-2:] == (build_dir, "rustc-info.txt"),
            "wrong native Rust build provenance")
    refs = [rust["compiler"]]
    for role, target in targets.items():
        actor, record, retained = report["participants"][role], rust["actors"][role], report["rust_build"][role]
        directory = absolute(record["argv"][5])
        log = record["cargo_log"]
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(directory), "-p", target.package, "--bin", target.program]
                and actor == record["binary"] and absolute(actor["path"]) == directory / "debug" / target.program
                and absolute(log["path"]) == compiler.parent.parent / ("bin-" + target.program + ".jsonl")
                and log["sha256"] == retained["sha256"],
                "wrong native Rust artifact or invocation: " + role)
        check_cargo(artifacts.observed(retained), actor, target, workspace, inputs)
        refs.append(log)
    return refs, rust["actors"][active]["argv"]


def project(artifacts, receipt, report, reference, rust):
    direction = receipt["direction"]
    case = CASE_BY_PROFILE.get(receipt["profile"])
    require(case is not None and direction in contract.DIRECTIONS and receipt["adapter"] == case.adapter
            and receipt["requirement"] == case.requirement and type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt),
            "wrong reviewed slot or reference origin")
    original = observation.run_header(report, GIT_BUILD if receipt["schema"] == 1 else PUBLISHED_BUILD,
                                      profile=case.comparison)
    participants = observation.run_participants(report)
    row = report["directions"][direction]
    require(type(row["owned_uid"]) is int and row["owned_uid"] > 0, "runtime was not unprivileged")

    def read(ref, limit):
        data = artifacts.observed(observation.direction_ref(direction, ref, profile=case.comparison))
        require(len(data) <= limit, "oversized NAT case artifact")
        return data

    folder = contract.case_directory(direction, profile=case.comparison)
    observed = observation.require_direction(read, row, direction, participants, original / folder,
                                             profile=case.comparison)
    refs, originals, staged, generated, version = c_build(artifacts, receipt, report, reference)
    digests = {path: ref["sha256"] for path, ref in staged.items()}
    processes, loaded = [], {}
    for name, role, snapshot, mappings in observed:
        official = observation.verify_libraries(mappings, role.startswith("c_"), digests)
        if role == "c_client":
            stems = {PurePosixPath(path).name.partition(".so")[0] for path in official}
            require({stem for _, stem in C_ACTORS.libraries} <= stems, "NAT CLI did not map its official client library")
        loaded.update((path, staged[path]) for path in official)
        frozen = [artifacts.run_ref(ref) for _, ref in mappings]
        require(all(artifacts.by_path.get(ref["path"]) == ref["sha256"] for ref in frozen),
                "original mapped image absent from artifacts")
        binary, *dependencies = frozen
        libraries = {ref["path"]: ref["sha256"] for ref in dependencies}
        processes.append({"role": name, "argv": snapshot["argv"], "binary": binary,
                          "binary_before": binary["sha256"], "binary_after": binary["sha256"],
                          "loaded_files_before": libraries, "loaded_files_after": libraries,
                          "exit_code": 0, "termination": "exited"})
    roles = contract.DIRECTIONS[direction]
    active = next(role for role in roles if role in RUST_TARGETS)
    rust_refs, argv = rust_build(artifacts, receipt, report, reference, rust, active)
    binaries = [participants[role] for role in roles]
    binaries.extend(originals[role] for role in roles if role in originals)
    build = BuildRequirements(case.profile, (*refs, *rust_refs, *loaded.values()), tuple(binaries),
                              rust["compiler"], argv, rust["host"], generated, version, None, None)
    return processes, build


def verify(root, receipt):
    artifacts = Artifacts(root, receipt)
    require(PurePosixPath(receipt["observation"]["path"]).name == "result.json",
            "missing original comparison result")
    report = decode(artifacts.read(receipt["observation"]))
    case = CASE_BY_PROFILE[receipt["profile"]]
    require(artifacts.by_path == retained_records(artifacts, report, receipt["direction"], case.comparison),
            "wrong frozen NAT artifacts")
    reference = decode(artifacts.observed(reference_record(report)))
    rust = decode(artifacts.read(receipt["build"]["receipt"]))
    processes, build = project(artifacts, receipt, report, reference, rust)
    require(receipt["processes"] == processes, "receipt differs from the actual NAT process observations")
    validate_build(artifacts, receipt, build)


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
        raise SystemExit(f"NAT evidence rejected: {error}")
