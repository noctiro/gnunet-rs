"""Bind locally built benchmark actors to the existing C and Cargo build records."""
from dataclasses import dataclass, replace
from hashlib import sha256 as hash_bytes
import json
import os
from pathlib import Path
import platform

from build_actor import (ACTOR_BUILD_KIND, MAX_ACTOR_RECEIPT, ROOT, actor_target, bounded_read, cargo_log_path,
                         workspace_source)
from build_reference import sha256
from daemon_compare.inputs import ReferenceBuild, verify_digests
from native_resources import linux_cpu_ticks
from reference.build_targets import BUILD_TYPES
from rust_build.artifacts import CargoArtifacts, MAX_CARGO_LOG


def optimized_rust_programs(output, targets, receipts, *, host, source):
    programs, reports, digests = {}, {}, {}
    for role, (kind, name, manifest) in targets.items():
        receipt = receipts[role].resolve(strict=True)
        if receipt.suffix != ".json":
            raise ValueError(f"{role} requires a .json build_actor.py receipt")
        raw_receipt = bounded_read(receipt, MAX_ACTOR_RECEIPT)
        build = json.loads(raw_receipt)
        if (not isinstance(build, dict) or type(build.get("schema")) is not int or build["schema"] != 1
                or build.get("kind") != ACTOR_BUILD_KIND):
            raise ValueError(f"{role} requires a build_actor.py receipt")
        if build.get("host") != host or build.get("source") != source:
            raise ValueError(f"{role} build receipt names different host or Rust source inputs")
        expected_target = actor_target(ROOT, kind, name, manifest)
        if build.get("target") != expected_target:
            raise ValueError(f"{role} build receipt names a different Cargo target")

        log = cargo_log_path(receipt)
        raw_log = bounded_read(log, MAX_CARGO_LOG)
        log_digest = hash_bytes(raw_log).hexdigest()
        if build.get("cargo_log") != {"path": log.name, "sha256": log_digest}:
            raise ValueError(f"{role} Cargo log does not match its build receipt")
        program = CargoArtifacts(raw_log).isolated_executable(kind, name, ROOT / manifest, optimized=True)
        program = program.resolve(strict=True)
        artifact = build.get("artifact")
        if (not isinstance(artifact, dict) or artifact.get("path") != str(program)
                or not isinstance(artifact.get("sha256"), str)):
            raise ValueError(f"{role} executable does not match its build receipt")
        programs[role] = program
        if program in digests and digests[program] != artifact["sha256"]:
            raise ValueError(f"{role} executable has conflicting build receipts")
        digests[program] = artifact["sha256"]
        digests[ROOT / manifest] = expected_target["manifest_sha256"]

        retained = output / "rust-build" / role
        retained.mkdir(parents=True)
        receipt_digest = hash_bytes(raw_receipt).hexdigest()
        files = ((receipt, raw_receipt, receipt_digest), (log, raw_log, log_digest))
        for path, raw, digest in files:
            copy = retained / path.name
            with copy.open("xb") as stream:
                stream.write(raw)
            digests[path] = digests[copy] = digest
        reports[role] = {"path": (retained / receipt.name).relative_to(output).as_posix(), "sha256": receipt_digest}
    return programs, reports, digests


def participants_for(programs, reference, digests):
    c_digests = {reference.digests[path]
                 for path in (*reference.executables.values(), *reference.statistics.values())}
    participants = {}
    for role, path in programs.items():
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"benchmark actor is not executable: {path}")
        if path in digests:
            digest = digests[path]
        else:
            digest = reference.digests[path] if path in reference.digests else sha256(path)
        if role.startswith("rust_") and digest in c_digests:
            raise ValueError(f"{role} matches a C executable")
        digests[path] = digest
        participants[role] = {"path": str(path), "sha256": digest, "file_bytes": path.stat().st_size}
    return participants


def reference_actors(path, profile, additional_profiles):
    reference = ReferenceBuild.load(path, profile)
    for name in additional_profiles:
        additional = ReferenceBuild.load(path, name)
        if additional.raw != reference.raw or additional.upstream != reference.upstream:
            raise ValueError("C build inputs changed while joining benchmark actor profiles")
        merged = {}
        for field in ("executables", "digests", "environment"):
            current, incoming = getattr(reference, field), getattr(additional, field)
            if any(current[key] != incoming[key] for key in current.keys() & incoming.keys()):
                raise ValueError(f"conflicting {field} in C benchmark actor profiles")
            merged[field] = current | incoming
        reference = replace(reference, **merged, plugins=tuple(dict.fromkeys(reference.plugins + additional.plugins)))
    return reference


def reference_build_type(receipt):
    # Historical build receipts already captured the Meson setup argv.
    modes = [arg.removeprefix("--buildtype=") for command in receipt.get("commands", ())
             if command.get("name") == "meson-setup" for arg in command.get("argv", ())
             if arg.startswith("--buildtype=")]
    recorded = receipt.get("build_type")
    if not modes and recorded is None:
        return None
    if len(modes) != 1 or modes[0] not in BUILD_TYPES or (recorded is not None and modes != [recorded]):
        raise ValueError("C build type does not match the recorded Meson setup command")
    return modes[0]


@dataclass(frozen=True)
class Inputs:
    reference: ReferenceBuild
    programs: dict[str, Path]
    digests: dict[Path, str]
    rust_source: dict

    @classmethod
    def load(cls, reference_path, profile, output, report, *, targets, receipts, extra=None, build_probe=None,
             additional_reference_profiles=(), statistics_client=False):
        reference = reference_actors(reference_path.resolve(strict=True), profile, additional_reference_profiles)
        build_type = reference_build_type(reference.receipt)
        if build_type != "release":
            raise ValueError("performance comparisons require the official C build with --build-type release "
                             f"(found {build_type or 'unknown build type'})")
        host = {"system": platform.system(), "machine": platform.machine()}
        if reference.receipt.get("host") != host:
            raise ValueError("the C build receipt must name the benchmark host OS and architecture")
        programs = {f"c_{role}": path for role, path in reference.executables.items()}
        if profile != "statistics":
            programs["c_statistics"] = reference.statistics["service"]
        if statistics_client:
            programs["c_statistics_client"] = reference.statistics["client"]
        source = workspace_source()
        rust, reports, digests = optimized_rust_programs(output, targets, receipts, host=host, source=source)
        programs.update(rust | (extra or {}))
        retained = output / "reference-build.json"
        with retained.open("xb") as stream:
            stream.write(reference.raw)
        digests[retained] = reference.receipt_identity()["sha256"]
        if build_probe is not None:
            build, label = build_probe
            driver = build(reference, output / label)
            programs["driver"] = driver
            receipt = driver.parent / "build-result.json"
            digests[receipt] = sha256(receipt)
            report["driver_build"] = {"path": receipt.relative_to(output).as_posix(), "sha256": digests[receipt]}
        participants = participants_for(programs, reference, digests)
        verify_digests(reference.digests | digests)
        clock = {"linux_cpu_ticks_per_second": ticks} if (ticks := linux_cpu_ticks()) else {}
        report.update(participants=participants, host=host, rust_source=source, upstream=reference.upstream,
                      resource_clock=clock,
                      reference_build={"path": retained.name, "sha256": digests[retained],
                                       "kind": reference.receipt["kind"],
                                       "build_type": build_type,
                                       "profiles": [profile, *additional_reference_profiles]}, rust_build=reports)
        return cls(reference, programs, digests, source)

    def verify(self):
        if not all((self.reference.receipt_unchanged(), self.reference.source_unchanged(),
                    self.reference.artifacts_unchanged())):
            raise ValueError("official C reference inputs changed")
        if self.rust_source != workspace_source():
            raise ValueError("Rust source inputs changed during the benchmark")
        verify_digests(self.digests)
