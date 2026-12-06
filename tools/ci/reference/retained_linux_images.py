"""Verify retained process images within a comparison run's capture budget."""

import hashlib
import os
import stat

from reference.linux_image_contract import CAPTURE_BYTES, READ_BYTES
from reference.linux_image_mappings import STORE, snapshot_mappings


class RetainedLinuxImages:
    """Validate a run's shared image store without buffering or rehashing images."""

    def __init__(self, root):
        self.directory = root / STORE
        self.verified = set()
        self.remaining = CAPTURE_BYTES

    def require_snapshot(self, snapshot, actor):
        for _, ref in snapshot_mappings(snapshot, actor):
            name = ref["sha256"]
            if name not in self.verified:
                self._verify(name)
                self.verified.add(name)

    def _verify(self, digest):
        path = self.directory / digest
        if self.directory.is_symlink() or path.is_symlink() or not path.is_file():
            raise ValueError("missing retained Linux process image: " + digest)
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            size = before.st_size
            if not stat.S_ISREG(before.st_mode) or not 0 < size <= self.remaining:
                raise ValueError("retained Linux process images exceed the run byte bound")
            remaining = size
            checksum = hashlib.sha256()
            while remaining:
                chunk = stream.read(min(remaining, READ_BYTES))
                if not chunk:
                    break
                checksum.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(stream.fileno())
            current = path.stat(follow_symlinks=False)
            state = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if (remaining or stream.read(1) or checksum.hexdigest() != digest
                    or state(before) != state(after) or state(after) != state(current)):
                raise ValueError("invalid retained Linux process image: " + digest)
        self.remaining -= size
