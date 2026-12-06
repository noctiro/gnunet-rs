"""Check the installed consumer manifest and that signing preserves HAP entries."""

import hashlib
import json
import stat
from zipfile import ZIP_STORED, ZipFile

from provenance import BYTECODE, MAX_ARTIFACT_BYTES, MAX_ENTRIES, file_identity

BUNDLE = "org.gnunet.consumer"
ABILITY = "EntryAbility"
MODULE = "entry"
HAP_NAME = "consumer.hap"
PAGE_INFO = ".pages.info"
MAX_METADATA_BYTES = 1024 * 1024


def check_hap_file(path):
    info = path.lstat()
    if (path.suffix != ".hap" or not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= MAX_ARTIFACT_BYTES):
        raise ValueError(f"Expected a regular consumer HAP of at most {MAX_ARTIFACT_BYTES} bytes: {path}")


def hap_contents(stream, *, signed):
    path = stream.name
    with ZipFile(stream) as package:
        entries = package.infolist()
        if len(entries) > MAX_ENTRIES or sum(item.file_size for item in entries) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"HAP contents exceed the consumer artifact limits: {path}")
        names = set()
        digests = {}
        for item in entries:
            name = item.orig_filename
            kind = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            if (name in names or name != item.filename or "\\" in name
                    or any(part in ("", ".", "..") for part in name.removesuffix("/").split("/"))
                    or kind not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)):
                raise ValueError(f"Invalid or duplicate HAP entry: {name!r}")
            names.add(name)
            if name == PAGE_INFO:
                # OpenHarmony hapsigner's -signCode 1 may add one stored page bitmap.
                if (not signed or item.compress_type != ZIP_STORED
                        or not 0 < item.file_size <= MAX_METADATA_BYTES or item.file_size % 8):
                    raise ValueError(f"Invalid signer page bitmap: {path}")
            with package.open(item) as data:
                digest = hashlib.file_digest(data, "sha256").hexdigest()
            if name != PAGE_INFO:
                digests[name] = digest
        if "module.json" not in names or package.getinfo("module.json").file_size > MAX_METADATA_BYTES:
            raise ValueError(f"Missing or oversized module.json: {path}")
        manifest = json.loads(package.read("module.json"))
        if (manifest["app"]["bundleName"] != BUNDLE or manifest["module"]["name"] != MODULE
                or manifest["module"]["mainElement"] != ABILITY):
            raise ValueError(f"HAP does not contain the consumer entry ability: {path}")
        return digests


def verify_haps(unsigned, signed, expected):
    baseline = hap_contents(unsigned, signed=False)
    required = {name: row["sha256"] for name, row in expected["native_libraries"].items()}
    required[BYTECODE] = expected["bytecode_sha256"]
    if any(baseline.get(name) != digest for name, digest in required.items()):
        raise ValueError("Unsigned HAP contents do not match its CI bytecode and ABI evidence")
    with signed.open("rb") as stream:
        signed_hap = file_identity(stream)
        package = hap_contents(stream, signed=True)
    if baseline != package:
        missing = sorted(baseline.keys() - package.keys())
        added = sorted(package.keys() - baseline.keys())
        changed = sorted(name for name in baseline.keys() & package.keys()
                         if baseline[name] != package[name])
        raise ValueError(f"Signing changed HAP entries: missing {missing}; added {added}; changed {changed}")
    before = expected["unsigned_hap"]["sha256"]
    after = signed_hap["sha256"]
    if before == after:
        raise ValueError("The signed HAP is identical to the unsigned HAP")
    return signed_hap
