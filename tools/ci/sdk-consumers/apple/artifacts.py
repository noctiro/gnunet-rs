"""Read retained consumer artifacts without following links or walking recursively."""

from contextlib import contextmanager
import hashlib
from itertools import islice
import os
from pathlib import Path
import stat


METADATA_BYTES = 64 << 10
LOG_BYTES = 64 << 20
BUNDLE_BYTES = 256 << 20
DIRECTORY_ENTRIES = 32


@contextmanager
def regular_file(path, limit):
    def open_file(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Expected a regular Apple SDK artifact: {path}")
    with open(path, "rb", opener=open_file) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError(f"Expected a regular Apple SDK artifact of at most {limit} bytes: {path}")
        yield stream


def read_bytes(path, limit=METADATA_BYTES):
    with regular_file(path, limit) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Apple SDK artifact exceeds {limit} bytes: {path}")
    return raw


def file_sha256(path, limit):
    digest = hashlib.sha256()
    size = 0
    with regular_file(path, limit) as stream:
        while chunk := stream.read(min(1 << 20, limit - size + 1)):
            size += len(chunk)
            if size > limit:
                raise ValueError(f"Apple SDK artifact exceeds {limit} bytes: {path}")
            digest.update(chunk)
    return digest.hexdigest(), size


class EvidenceFiles:
    def __init__(self, root):
        self.root = root
        self.remaining = BUNDLE_BYTES
        self.directory(Path())

    def directory(self, relative):
        if relative.anchor or ".." in relative.parts:
            raise ValueError(f"Invalid Apple SDK evidence path: {relative}")
        path = self.root
        for component in (None, *relative.parts):
            if component is not None:
                path /= component
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise ValueError(f"Expected an Apple SDK evidence directory: {path}")
        return path

    def children(self, relative):
        try:
            directory = self.directory(relative)
        except FileNotFoundError:
            return []
        with os.scandir(directory) as entries:
            children = [(entry.name, entry.stat(follow_symlinks=False).st_mode)
                        for entry in islice(entries, DIRECTORY_ENTRIES + 1)]
        if len(children) > DIRECTORY_ENTRIES:
            raise ValueError(f"Too many Apple SDK evidence entries: {directory}")
        if any(not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) for _, mode in children):
            raise ValueError(f"Expected regular files or directories in Apple SDK evidence: {directory}")
        return sorted((relative / name, stat.S_ISDIR(mode)) for name, mode in children)

    def file(self, relative):
        if not relative.parts or relative.name == "..":
            raise ValueError(f"Invalid Apple SDK evidence path: {relative}")
        return self.directory(relative.parent) / relative.name

    def read(self, relative):
        return read_bytes(self.file(relative))

    def identity(self, relative, limit=LOG_BYTES):
        digest, size = file_sha256(self.file(relative), min(self.remaining, limit))
        self.remaining -= size
        return identity(relative, digest)


def identity(relative, digest):
    return {"path": relative.as_posix(), "sha256": digest}
