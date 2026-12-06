"""Hash tracked source bytes and the specification independently of xtask."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess

IGNORED_DIRS = {"target", ".git", "__pycache__"}
FINGERPRINT_ALGORITHM = "xtask-inputs-v2"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_mode(path):
    metadata = path.lstat()
    if getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"fingerprint input cannot be a reparse point: {path}")
    return metadata.st_mode


def tracked_source_files(root):
    index = subprocess.check_output(["git", "ls-files", "--cached", "--stage", "--full-name", "-z"],
                                    cwd=root, timeout=30)
    seen = set()
    checked_dirs = {root}
    if index and not index.endswith(b"\0"):
        raise ValueError("unterminated Git index entry")
    for entry in index.split(b"\0")[:-1]:
        info, path = entry.split(b"\t", 1)
        name = path.decode("utf-8")
        if name.startswith("spec/"):
            continue
        mode, _, stage = info.split()
        parts = name.split("/")
        if (mode not in (b"100644", b"100755") or stage != b"0" or name in seen
                or any(part in ("", ".", "..") or "\\" in part or ":" in part for part in parts)):
            raise ValueError(f"invalid tracked source input: {name!r}")
        seen.add(name)
        current = root
        for part in parts[:-1]:
            current /= part
            if current not in checked_dirs:
                if not stat.S_ISDIR(file_mode(current)):
                    raise ValueError(f"source parent is not a real directory: {current}")
                checked_dirs.add(current)
        yield current / parts[-1]


def specification_files(root):
    directory = root / "spec"
    if not stat.S_ISDIR(file_mode(directory)):
        raise ValueError(f"specification root is not a real directory: {directory}")

    def fail(error):
        raise error

    found = []
    for current, directories, files in os.walk(directory, followlinks=False, onerror=fail):
        for name in directories + files:
            path = Path(current) / name
            if stat.S_ISLNK(file_mode(path)):
                raise ValueError(f"source/normative fingerprint refuses symbolic links: {path}")
        directories[:] = sorted(name for name in directories if name not in IGNORED_DIRS)
        found.extend(Path(current) / name for name in files)
    return found


def fingerprint_files(root, files):
    previous = bytes(32)
    rows = []
    for path in sorted(files, key=lambda path: path.relative_to(root).as_posix().encode("utf-8")):
        if not stat.S_ISREG(file_mode(path)):
            raise ValueError(f"fingerprint input is not a regular file: {path}")
        name, data = path.relative_to(root).as_posix(), path.read_bytes()
        encoded = name.encode("utf-8")
        fold = hashlib.sha256(previous)
        for part in (len(encoded).to_bytes(8, "big"), encoded, len(data).to_bytes(8, "big"), data):
            fold.update(part)
        previous = fold.digest()
        rows.append({"path": name, "bytes": len(data), "sha256": digest(data)})
    return previous.hex(), rows


def fingerprints(root, *, require_tracked=False):
    if require_tracked and subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root, timeout=30):
        raise ValueError("evidence requires every nonignored input to be tracked")
    source, source_rows = fingerprint_files(root, tracked_source_files(root))
    spec, spec_rows = fingerprint_files(root, specification_files(root))
    if not source_rows or not spec_rows:
        raise ValueError("source/specification input set is empty")
    return {"algorithm": FINGERPRINT_ALGORITHM, "source_sha256": source, "spec_sha256": spec,
            "source_files": source_rows, "spec_files": spec_rows}

