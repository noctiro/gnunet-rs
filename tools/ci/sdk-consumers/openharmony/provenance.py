"""Bind the OpenHarmony source HAR, verified consumer HAP and device evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

FIXTURE = Path(__file__).resolve().parent
ROOT = FIXTURE.parents[3]
PLATFORM = ROOT / "platform/openharmony"
LIBRARY = "libgnunet_node.so"
BYTECODE = "ets/modules.abc"
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_RECEIPT_BYTES = 64 * 1024
SCHEMA = 1
CONSUMER_KIND = "openharmony-sdk-consumer"
CONSUMER_RECEIPT = "consumer.json"
SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")


def sha256(text):
    if not SHA256.fullmatch(text):
        raise argparse.ArgumentTypeError("expected a lowercase SHA-256 digest")
    return text


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def file_identity(stream):
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARTIFACT_BYTES:
        raise ValueError(f"Expected a nonempty regular artifact of at most {MAX_ARTIFACT_BYTES} bytes")
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    return {"bytes": info.st_size, "sha256": digest}


def checkout_revision():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", ROOT, *args])

    revision = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    if not REVISION.fullmatch(revision):
        raise ValueError("Expected a full Git commit ID")
    if git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
        raise ValueError("OpenHarmony SDK qualification requires a clean source checkout")
    return revision


def sdk_profile():
    release = json.loads((PLATFORM / "sdk-release.json").read_text(encoding="utf-8"))
    api = release["api"]
    if type(api) is not int or api < 1:
        raise ValueError(f"Expected a positive OpenHarmony API level: {api!r}")
    return {
        "api": api,
        "version": release["version"],
        "sdk_sha256": release["sha256"],
        "application_tools_sha256": release["applicationTools"]["sha256"],
    }


def abi_profile():
    profile = (PLATFORM / "abis.tsv").read_text(encoding="utf-8")
    return {f"libs/{abi}/{LIBRARY}": target
            for abi, target in (line.split("\t") for line in profile.splitlines())}


def source_har_inventory(root):
    """Hash paths and bytes so staging does not rely on artifact ZIP metadata."""
    pending = [root]
    files = {}
    entries = size = 0
    while pending:
        for path in pending.pop().iterdir():
            entries += 1
            if entries > MAX_ENTRIES:
                raise ValueError("Source HAR has too many entries")
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                # Empty files are legitimate source inputs.
                size += info.st_size
                if size > MAX_ARTIFACT_BYTES:
                    raise ValueError("Source HAR contents exceed the artifact size limit")
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                files[path.relative_to(root).as_posix()] = {"bytes": info.st_size, "sha256": digest}
            else:
                raise ValueError(f"Expected a regular file or directory in the source HAR: {path}")
    return files, hashlib.sha256(canonical(files)).hexdigest()


def new_consumer_receipt(revision, sdk, source_digest, libraries, bytecode, hap):
    with hap.open("rb") as stream:
        artifact = file_identity(stream)
    return {
        "schema": SCHEMA,
        "kind": CONSUMER_KIND,
        "source_revision": revision,
        "sdk": sdk,
        "source_har_sha256": source_digest,
        "native_libraries": {
            name: {"target": target, "sha256": libraries[name]}
            for name, target in abi_profile().items()
        },
        "bytecode_sha256": bytecode,
        "unsigned_hap": artifact,
    }


def write_receipt(path, value):
    data = canonical(value)
    with path.open("xb") as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def read_small_file(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"Expected a nonempty regular file of at most {limit} bytes: {path}")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError(f"File is empty or exceeds {limit} bytes: {path}")
    return raw


def read_receipt(path, expected, label):
    raw = read_small_file(path, MAX_RECEIPT_BYTES)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"{label} receipt does not match the separately recorded SHA-256")
    report = json.loads(raw)
    if not isinstance(report, dict) or canonical(report) != raw:
        raise ValueError(f"{label} receipt must be a canonical JSON record")
    return report


def validate_consumer(receipt, expected, revision, unsigned):
    """Check the trusted CI receipt against current source and the unsigned HAP."""
    report = read_receipt(receipt, expected, "CI consumer")
    fields = {"schema", "kind", "source_revision", "sdk", "source_har_sha256",
              "native_libraries", "bytecode_sha256", "unsigned_hap"}
    if (report.keys() != fields
            or type(report["schema"]) is not int or report["schema"] != SCHEMA
            or report["kind"] != CONSUMER_KIND or report["source_revision"] != revision
            or report["sdk"] != sdk_profile()):
        raise ValueError("Consumer receipt does not match the source checkout and SDK profile")

    def is_digest(value):
        return isinstance(value, str) and SHA256.fullmatch(value) is not None

    libraries = report["native_libraries"]
    targets = abi_profile()
    if (not is_digest(report["source_har_sha256"]) or not is_digest(report["bytecode_sha256"])
            or not isinstance(libraries, dict) or libraries.keys() != targets.keys()
            or any(not isinstance(row, dict) or row.keys() != {"target", "sha256"}
                   or row["target"] != targets[name] or not is_digest(row["sha256"])
                   for name, row in libraries.items())):
        raise ValueError("Consumer receipt does not contain the expected HAR, bytecode and ABI digests")
    if report["unsigned_hap"] != file_identity(unsigned):
        raise ValueError("Unsigned HAP does not match the verified CI consumer artifact")
    return report
