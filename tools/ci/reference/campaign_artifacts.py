"""Read bounded, hashed files named by an official comparison case."""

import hashlib
import json
from pathlib import Path


def retained_bytes(directory, name, digest, maximum, profile):
    if not isinstance(name, str) or not name or name in (".", "..") or Path(name).name != name:
        raise ValueError(f"missing {profile} artifact name")
    path = directory / name
    if directory.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError(f"missing retained {profile} artifact {name}")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"invalid retained {profile} artifact {name}")
    return raw


def require_reference_manifest(directory, report):
    raw = retained_bytes(directory, "reference-build.json", report.get("reference_receipt_sha256"),
                         8 * 1024 * 1024, "reference build")
    manifest = json.loads(raw)
    if (not isinstance(manifest, dict) or manifest.get("kind") != report.get("reference_build_kind")
            or manifest.get("status") != "passed" or manifest.get("source_unchanged") is not True
            or not isinstance(manifest.get("upstream"), dict) or manifest["upstream"] != report.get("upstream")):
        raise ValueError("retained reference build does not match the comparison result")
