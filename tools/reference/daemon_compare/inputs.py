"""Bind daemon comparisons to an official Git revision or signed GNU package."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import build_reference
from build_reference import (BUILD_ORIGINS, POLICY, PUBLISHED_BUILD, check_reference_config, config_pairs,
                             library_pairs, loader_environment, plugin_pairs, recorded_source_state,
                             reference_version, sha256)
from reference import build_targets, layout
from reference.build_targets import OPTIONAL_ACTORS, PLUGIN_DIR, QUIC_PROFILE, STATISTICS_CONFIGS, STATISTICS_LIBRARIES, STATISTICS_TARGETS
from reference.layout import CONFIG_HEADER
import published_source

ROOT = Path(__file__).resolve().parents[3]


def source_revision():
    git = ["git", "--no-optional-locks", "-C", str(ROOT)]
    if subprocess.check_output([*git, "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"]):
        raise ValueError("binding a daemon comparison to HEAD requires a clean source checkout")
    return subprocess.check_output([*git, "rev-parse", "--verify", "HEAD^{commit}"], text=True).strip()


def verify_digests(digests):
    for path, expected in digests.items():
        if sha256(path) != expected:
            raise ValueError(f"daemon comparison input changed: {path}")


def snapshot_program(binary, directory, name, *, expected=None):
    target = directory / name
    shutil.copy2(binary, target)
    target.chmod(0o700)
    verify_digests({target: expected if expected is not None else sha256(binary)})
    return target


def executable_inputs(rows, targets, build, prefix):
    if rows.keys() != targets.keys():
        raise ValueError("reference executable roles do not match the build profile")
    executables, inputs = {}, []
    for role, target in targets.items():
        row = rows[role]
        original = build / target.build_path
        staged = prefix / target.install_dir / original.name
        if Path(row["path"]) != staged or Path(row["built_path"]) != original:
            raise ValueError(f"wrong executable for reference role {role}")
        executables[role] = staged
        inputs.extend((row, {"path": original, "sha256": row["sha256"]}))
    return executables, inputs


def staged_inputs(rows, pairs):
    """Require every installed input and bind it back to its original build file."""
    originals = {target: source for source, target in pairs}
    if len(rows) != len(originals) or {Path(row["path"]) for row in rows} != originals.keys():
        raise ValueError("staged reference input paths do not match the build profile")
    for row in rows:
        path = Path(row["path"])
        source = originals[path]
        linked = path.is_symlink()
        if (linked != row.get("symlink", False)
                or ("symlink" in row and linked != source.is_symlink())
                or (linked and source.readlink() != path.readlink())):
            raise ValueError(f"staged reference link differs from the build: {path}")
        yield row
        yield {"path": source, "sha256": row["sha256"]}


def installed_plugins_match(paths):
    if not paths:
        return True
    # GNUNET_PLUGIN_load_all scans the prefix by basename; a new module can
    # change BLOCK behavior even if the hashes of all recorded files still agree.
    return (set(paths) == set(paths[0].parent.glob("libgnunet_plugin_*"))
            and all(path.is_file() and not path.is_symlink() for path in paths))


def quiche_inputs(record, prefix):
    from reference.quiche_provider import load_provider

    provider = load_provider(Path(record["receipt"]))
    if record["inputs"] != list(provider.inputs):
        raise ValueError("libquiche provider inputs differ from the C build receipt")
    library = prefix / "lib" / provider.library.name
    if record["library"] != {"path": str(library), "sha256": provider.library_sha256} or library.is_symlink():
        raise ValueError("staged libquiche differs from the selected provider")
    return (*provider.inputs, record["library"])


@dataclass(frozen=True)
class ReferenceBuild:
    path: Path
    raw: bytes
    receipt: dict
    upstream: dict
    profile: str
    environment: dict[str, str]
    executables: dict[str, Path]
    statistics: dict[str, Path]
    digests: dict[Path, str]
    plugins: tuple[Path, ...] = ()

    @classmethod
    def load(cls, path, profile, *, expected_origin=None):
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if expected_origin is not None and receipt.get("kind") != BUILD_ORIGINS[expected_origin]:
            raise ValueError(f"expected a {expected_origin} reference build")
        if (receipt.get("kind") not in BUILD_ORIGINS.values() or receipt.get("status") != "passed"
                or receipt.get("source_unchanged") is not True):
            raise ValueError("expected a successful official C build with unchanged sources")
        if profile != "statistics" and (profile not in OPTIONAL_ACTORS or profile not in receipt):
            raise ValueError(f"reference build has no {profile} profile")
        upstream = recorded_source_state(receipt)
        if upstream != receipt["upstream"]:
            raise ValueError("reference source changed since build")
        generated = receipt["generated_config"]
        build, prefix = Path(receipt["build"]), Path(receipt["prefix"])
        if Path(generated["path"]) != build / CONFIG_HEADER:
            raise ValueError("unexpected generated C configuration path")
        check_reference_config(build / CONFIG_HEADER, reference_version(receipt))
        environment = loader_environment(prefix)
        if receipt["runtime_environment"] != environment:
            raise ValueError("reference loader environment does not match the staged prefix")
        if sys.platform == "linux":
            del environment["DYLD_LIBRARY_PATH"]
        statistics, base_inputs = executable_inputs(receipt["artifacts"], STATISTICS_TARGETS, build, prefix)
        executables = statistics
        rows = [*base_inputs, *staged_inputs(receipt["libraries"], library_pairs(build, prefix, STATISTICS_LIBRARIES)),
                *staged_inputs(receipt["default_configurations"], config_pairs(build, prefix, STATISTICS_CONFIGS)), generated,
                {"path": build_reference.__file__, "sha256": receipt["builder_sha256"]},
                {"path": build_targets.__file__, "sha256": receipt["build_targets_sha256"]},
                {"path": layout.__file__, "sha256": receipt["build_layout_sha256"]},
                {"path": POLICY, "sha256": receipt["reference_policy_sha256"]}]
        plugins = ()
        if profile != "statistics":
            actors, descriptor = receipt[profile], OPTIONAL_ACTORS[profile]
            executables, actor_inputs = executable_inputs(actors["artifacts"], descriptor.executables, build, prefix)
            rows.extend(actor_inputs)
            rows.extend(staged_inputs(actors["libraries"], library_pairs(build, prefix, descriptor.libraries)))
            configs = actors["generated_configurations"]
            if [Path(row["path"]) for row in configs] != [build / item for item in descriptor.generated_configs]:
                raise ValueError("wrong generated default configurations for reference profile")
            rows.extend(configs)
            if descriptor.plugins:
                # All optional modules share the upstream installation directory.
                installed = []
                for name, other in OPTIONAL_ACTORS.items():
                    if name in receipt and other.plugins:
                        pairs = list(plugin_pairs(build, prefix, other.plugins))
                        rows.extend(staged_inputs(receipt[name]["plugins"], pairs))
                        installed.extend(target for _, target in pairs)
                plugins = tuple(dict.fromkeys(installed))
                if not installed_plugins_match(plugins):
                    raise ValueError("installed reference plugins do not match the build profile")
                environment["LTDL_LIBRARY_PATH"] = str(prefix / PLUGIN_DIR)
        if profile == QUIC_PROFILE:
            rows.extend(quiche_inputs(receipt["quiche_provider"], prefix))
        if receipt["kind"] == PUBLISHED_BUILD:
            rows.append({"path": published_source.__file__, "sha256": receipt["published_verifier_sha256"]})
            published_source.verify_recorded_signature(receipt["published_inputs"])
        digests = {}
        for row in rows:
            path_key, digest = Path(row["path"]), row["sha256"]
            if digests.setdefault(path_key, digest) != digest:
                raise ValueError(f"conflicting reference hashes: {path_key}")
        verify_digests(digests)
        return cls(path, raw, receipt, upstream, profile, environment, executables, statistics, digests, plugins)

    def receipt_identity(self):
        return {"path": str(self.path.resolve()), "sha256": hashlib.sha256(self.raw).hexdigest()}

    def receipt_unchanged(self):
        return self.path.read_bytes() == self.raw

    def source_unchanged(self):
        if self.receipt["kind"] == PUBLISHED_BUILD:
            source = Path(self.receipt["source"])
            return published_source.source_unchanged(source, self.receipt["published_inputs"], self.upstream)
        return recorded_source_state(self.receipt) == self.upstream

    def artifacts_unchanged(self):
        return installed_plugins_match(self.plugins) and all(sha256(path) == expected for path, expected in self.digests.items())

    def bind(self, output, report, actors):
        revision = source_revision()
        digests = dict(self.digests)
        official_programs = {digests[path] for path in (*self.executables.values(), *self.statistics.values())}
        participants = {}
        for name, path in actors.items():
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError(f"daemon comparison participant is not executable: {path}")
            if path not in digests:
                digests[path] = sha256(path)
            if name.startswith("rust_") and digests[path] in official_programs:
                raise ValueError(f"{name} is a copy of an official C executable")
            participants[name] = {"path": str(path), "sha256": digests[path]}
        report.update(source_revision=revision, upstream=self.upstream, participants=participants,
                      reference_build_kind=self.receipt["kind"], reference_profile=self.profile,
                      reference_receipt_sha256=self.receipt_identity()["sha256"])
        (output / "reference-build.json").write_bytes(self.raw)
        return ComparisonInputs(self, revision, digests)


@dataclass(frozen=True)
class ClientService:
    client: Path
    service: Path
    c_client: bool
    reference_environment: dict[str, str]

    @classmethod
    def from_direction(cls, reference, direction, *, rust_client=None, rust_service=None):
        if direction == "C-to-Rust" and rust_service is not None:
            return cls(reference.executables["client"], rust_service, True, reference.environment)
        if direction == "Rust-to-C" and rust_client is not None:
            return cls(rust_client, reference.executables["service"], False, reference.environment)
        if direction in ("C-to-Rust", "Rust-to-C"):
            raise ValueError(f"missing Rust participant for {direction}")
        raise ValueError(f"unknown client/service direction: {direction}")

    def environments(self, private):
        """Keep the C loader settings with the C executable in either direction."""
        official = {**private, **self.reference_environment}
        return (official, private) if self.c_client else (private, official)


@dataclass(frozen=True)
class ClientServiceComparison:
    reference: ReferenceBuild
    rust_client: Path | None
    rust_service: Path | None

    def pair(self, direction):
        return ClientService.from_direction(self.reference, direction,
                                            rust_client=self.rust_client, rust_service=self.rust_service)

    def bind(self, output, report, **helpers):
        participants = {
            "c_client": self.reference.executables["client"], "c_service": self.reference.executables["service"],
        }
        if self.rust_client is not None:
            participants["rust_client"] = self.rust_client
        if self.rust_service is not None:
            participants["rust_service"] = self.rust_service
        if participants.keys() & helpers.keys():
            raise ValueError("a comparison helper cannot replace a client or service")
        return self.reference.bind(output, report, participants | helpers)


@contextmanager
def client_service_comparison(args, report, profile, **helpers):
    reference = ReferenceBuild.load(args.reference, profile, expected_origin=args.expect_origin)
    client = args.rust_client.resolve(strict=True) if args.rust_client is not None else None
    service = args.rust_service.resolve(strict=True) if args.rust_service is not None else None
    comparison = ClientServiceComparison(reference, client, service)
    inputs = comparison.bind(args.output, report, **helpers)
    yield comparison
    inputs.verify()


@dataclass(frozen=True)
class ComparisonInputs:
    reference: ReferenceBuild
    revision: str
    digests: dict[Path, str]

    def verify(self):
        reference = self.reference
        if source_revision() != self.revision or not reference.receipt_unchanged() or not reference.source_unchanged():
            raise ValueError("daemon comparison source or build receipt changed during the run")
        if not installed_plugins_match(reference.plugins):
            raise ValueError("installed reference plugins changed during the run")
        verify_digests(self.digests)
