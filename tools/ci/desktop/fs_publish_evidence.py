"""Read the packaged FS publication helper's original binary stdout."""

from pathlib import PurePosixPath, PureWindowsPath
import struct


LOG = "fs-publish-helper.frames"
ROOT = "publish-input"
FILES = (("top.txt",), ("nested", "one.txt"), ("nested", "two.txt"))
HEADER = struct.Struct("!HH")
FILE, DIRECTORY, COUNTED, METADATA, FINISHED = 420, 421, 424, 425, 426
EMPTY_V2 = struct.pack("!III", 2, 0, 0)
MAX_CAPTURE = 64 * 1024


def messages(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_CAPTURE + 1)
    if len(raw) > MAX_CAPTURE:
        raise ValueError(f"{path}: oversized FS publish helper observation")
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < HEADER.size:
            raise ValueError(f"{path}: truncated FS publish helper header")
        size, kind = HEADER.unpack_from(raw, offset)
        end = offset + size
        if size < HEADER.size or end > len(raw):
            raise ValueError(f"{path}: invalid FS publish helper frame length")
        yield kind, raw[offset + HEADER.size:end]
        offset = end


def c_path(path):
    return str(path).encode("utf-8") + b"\0"


def validate(path, system):
    root = (PureWindowsPath if system == "Windows" else PurePosixPath)(ROOT)
    files = [root.joinpath(*parts) for parts in FILES]
    waiting_files = {c_path(file): c_path(file.parent) for file in files}
    waiting_directories = {c_path(root): None}
    for file in files:
        for parent in file.parents:
            if parent == root:
                break
            waiting_directories[c_path(parent)] = c_path(parent.parent)

    waiting = {DIRECTORY: waiting_directories, FILE: waiting_files}
    rows = messages(path)
    parents, counted = [], []
    for kind, payload in rows:
        if kind == COUNTED and not payload and not (parents or waiting_files or waiting_directories):
            break
        if kind == DIRECTORY and payload == b"..\0" and parents:
            parents.pop()
            continue
        current = parents[-1] if parents else None
        expected = waiting.get(kind)
        if expected is None or payload not in expected or expected.pop(payload) != current:
            raise ValueError(f"{path}: invalid FS publish helper tree or COUNTING_DONE")
        if kind == DIRECTORY:
            parents.append(payload)
        else:
            counted.append(payload)
    else:
        raise ValueError(f"{path}: missing FS publish helper COUNTING_DONE")

    for name in reversed(counted):
        if next(rows, None) != (METADATA, name + EMPTY_V2):
            raise ValueError(f"{path}: expected reverse file order with empty v2 metadata")
    if next(rows, None) != (FINISHED, b"") or next(rows, None) is not None:
        raise ValueError(f"{path}: expected one final FS publish helper FINISHED")
    return {"counted_files": len(counted), "metadata": "disabled"}
