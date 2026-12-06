"""Retain Cargo's single-target build messages for reference participants."""

import hashlib
from pathlib import Path
import sys

from .inputs import verify_digests

TOOLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TOOLS))
from rust_build.artifacts import CargoArtifacts, MAX_CARGO_LOG


def bind_build_logs(output, report, actors, targets, sources):
    builds = report["rust_build"] = {}
    digests = {}
    for role, (kind, name, manifest) in targets.items():
        source = sources[role].resolve(strict=True)
        with source.open("rb") as stream:
            raw = stream.read(MAX_CARGO_LOG + 1)
        if len(raw) > MAX_CARGO_LOG:
            raise ValueError(f"Cargo log exceeds the retained build bound: {source}")
        executable = CargoArtifacts(raw).isolated_executable(kind, name, TOOLS.parent / manifest)
        if executable.resolve(strict=True) != actors[role]:
            raise ValueError(f"{role} differs from the executable in its Cargo messages")
        retained = output / f"{name}.cargo.jsonl"
        with retained.open("xb") as stream:
            stream.write(raw)
        digest = hashlib.sha256(raw).hexdigest()
        builds[role] = {"path": retained.name, "sha256": digest}
        digests.update({source: digest, retained: digest})
    verify_digests(digests)
    return digests
