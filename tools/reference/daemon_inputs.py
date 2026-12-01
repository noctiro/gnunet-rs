"""Bind a pinned daemon build and comparison executables to the recorded run."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess

from build_reference import GIT_BUILD, POLICY, check_reference_config, recorded_source_state, sha256

ROOT = Path(__file__).resolve().parents[2]


def source_revision():
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def verify_digests(digests):
    for path, expected in digests.items():
        if sha256(path) != expected:
            raise ValueError(f"daemon comparison input changed: {path}")


@dataclass(frozen=True)
class PinnedBuild:
    path: Path
    raw: bytes
    receipt: dict
    upstream: dict
    environment: dict[str, str]
    executables: dict[str, Path]
    digests: dict[Path, str]

    @classmethod
    def load(cls, path, profile):
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if (receipt.get("kind") != GIT_BUILD or receipt.get("status") != "passed"
                or receipt.get("source_unchanged") is not True or profile not in receipt):
            raise ValueError(f"expected the unmodified pinned Git C build with --with-{profile.replace('_', '-')}")
        upstream = recorded_source_state(receipt)
        if upstream != receipt["upstream"]:
            raise ValueError("reference source changed since build")
        actors = receipt[profile]
        generated = receipt["generated_config"]
        check_reference_config(Path(generated["path"]), upstream["tag"].removeprefix("v"))
        prefix = Path(receipt["prefix"])
        libraries = str(prefix / "lib")
        environment = {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libraries}
        if receipt["runtime_environment"] != {**environment, "DYLD_LIBRARY_PATH": libraries}:
            raise ValueError("reference loader environment does not match the staged prefix")
        rows = [*actors["artifacts"].values(), *actors["libraries"], *receipt["libraries"],
                *receipt["default_configurations"], generated,
                {"path": Path(__file__).with_name("build_reference.py"), "sha256": receipt["builder_sha256"]},
                {"path": POLICY, "sha256": receipt["reference_policy_sha256"]}]
        if "generated_default_configuration" in actors:
            rows.append(actors["generated_default_configuration"])
        for row in actors["artifacts"].values():
            rows.append({"path": row["built_path"], "sha256": row["sha256"]})
        digests = {}
        for row in rows:
            path_key, digest = Path(row["path"]), row["sha256"]
            if digests.setdefault(path_key, digest) != digest:
                raise ValueError(f"conflicting reference hashes: {path_key}")
        verify_digests(digests)
        executables = {name: Path(row["path"]) for name, row in actors["artifacts"].items()}
        return cls(path, raw, receipt, upstream, environment, executables, digests)

    def bind(self, output, report, actors):
        revision = source_revision()
        digests = dict(self.digests)
        participants = {}
        for name, path in actors.items():
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError(f"daemon comparison participant is not executable: {path}")
            if path not in digests:
                digests[path] = sha256(path)
            participants[name] = {"path": str(path), "sha256": digests[path]}
        report.update(source_revision=revision, upstream=self.upstream, participants=participants,
                      reference_receipt_sha256=hashlib.sha256(self.raw).hexdigest())
        (output / "reference-build.json").write_bytes(self.raw)
        return ComparisonInputs(self, revision, digests)


@dataclass(frozen=True)
class ComparisonInputs:
    reference: PinnedBuild
    revision: str
    digests: dict[Path, str]

    def verify(self):
        reference = self.reference
        if (source_revision() != self.revision or reference.path.read_bytes() != reference.raw
                or recorded_source_state(reference.receipt) != reference.upstream):
            raise ValueError("daemon comparison source or build receipt changed during the run")
        verify_digests(self.digests)
