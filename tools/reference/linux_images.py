"""Capture executable file images for a live, owned Linux child."""

import hashlib
import os
from pathlib import Path
import stat
import tempfile

from linux_image_contract import ARGV_BYTES, CAPTURE_BYTES, IMAGE_COUNT, MAP_BYTES, READ_BYTES


def identity(info):
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


def file_state(info):
    return identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns


def stable_digest(stream, state, copy=None):
    remaining = state[1]
    digest = hashlib.sha256()
    while remaining:
        chunk = stream.read(min(remaining, READ_BYTES))
        if not chunk:
            raise ValueError("mapped image shrank while reading")
        digest.update(chunk)
        if copy is not None:
            copy.write(chunk)
        remaining -= len(chunk)
    if stream.read(1) or file_state(os.fstat(stream.fileno())) != state:
        raise ValueError("mapped image changed while reading")
    return digest.hexdigest()


def executable_mappings(data):
    """Return a bounded set of file-backed executable map identities and paths."""
    images = {}
    for line in data.split(b"\n"):
        if not line:
            continue
        fields = line.split(None, 5)
        if len(fields) < 5 or len(fields[1]) != 4:
            raise ValueError("malformed Linux process maps")
        inode = int(fields[4])
        if inode == 0 or fields[1][2] != ord("x"):
            continue
        if (len(fields) != 6 or not fields[5].startswith(b"/")
                or fields[5].startswith(b"//") or b".." in fields[5].split(b"/")):
            raise ValueError("executable map has no absolute file path")
        major, minor = fields[3].split(b":")
        key = int(major, 16), int(minor, 16), inode
        images.setdefault(key, fields[5])
        if len(images) > IMAGE_COUNT:
            raise ValueError("Linux executable mapping count exceeded")
    return images


def mappings(process):
    with os.fdopen(os.open("maps", os.O_RDONLY, dir_fd=process), "rb") as stream:
        data = stream.read(MAP_BYTES + 1)
    if len(data) > MAP_BYTES or (data and not data.endswith(b"\n")):
        raise ValueError("Linux process maps exceeded the capture bound or were incomplete")
    return executable_mappings(data)


def arguments(process):
    with os.fdopen(os.open("cmdline", os.O_RDONLY, dir_fd=process), "rb") as stream:
        data = stream.read(ARGV_BYTES + 1)
    if not data or len(data) > ARGV_BYTES or not data.endswith(b"\0"):
        raise ValueError("Linux process arguments exceeded the capture bound or were incomplete")
    return [os.fsdecode(value) for value in data[:-1].split(b"\0")]


def open_mapped(root, path, expected):
    # Qualify the name without opening a replacement special file. Reopen
    # that same held object for content, even if its path later changes.
    fd = os.open(path[1:], os.O_PATH | os.O_NOFOLLOW, dir_fd=root)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or identity(info) != expected:
            raise ValueError("mapped image no longer names the original file")
        return os.fdopen(os.open(f"/proc/self/fd/{fd}", os.O_RDONLY), "rb")
    finally:
        os.close(fd)


class Images:
    """Observe native executable images, optionally keeping their original bytes."""

    def __init__(self, output, *, with_argv=False, reuse=False, retain=True):
        self.output = Path(output)
        self.directory = self.output / "runtime-images" if retain else None
        self.with_argv = with_argv
        self.reuse = reuse
        self.retained_bytes = 0
        self.retained = {}
        if reuse:
            if not retain:
                raise ValueError("only retained image observations can reuse a store")
            self.refresh_extent()
        elif retain:
            self.directory.mkdir()

    def refresh_extent(self):
        """Reconcile the byte budget before handing the store to its next writer."""
        retained = 0
        with os.scandir(self.directory) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if (len(entry.name) != 64 or any(c not in "0123456789abcdef" for c in entry.name)
                        or not stat.S_ISREG(info.st_mode) or info.st_size == 0):
                    raise ValueError("unexpected file in the retained image store")
                retained += info.st_size
                if retained > CAPTURE_BYTES:
                    raise ValueError("retained Linux executable images exceeded the run byte bound")
        self.retained_bytes = retained

    def _reference(self, stream, expected, remaining):
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or identity(before) != expected:
            raise ValueError("mapped image no longer names the original file")
        count = before.st_size
        if not 0 < count <= remaining:
            raise ValueError("Linux executable images exceeded the capture byte bound")

        state = file_state(before)
        if self.directory is None:
            return {"sha256": stable_digest(stream, state)}, count
        known = self.retained.get(state)
        value = None
        if known is not None or self.reuse:
            # Short-lived observers share the store without sharing a cache of
            # inode states. Hash existing images without writing another copy.
            value = stable_digest(stream, state)
            destination = self.directory / value
            present = destination.is_file()
            if known is not None and (value != known or not present):
                raise ValueError("retained executable image changed between observations")
            if present:
                return self._remember(state, value, destination, count)
            stream.seek(0)
        with tempfile.NamedTemporaryFile(dir=self.directory) as temporary:
            copied = stable_digest(stream, state, temporary)
            if value is not None and copied != value:
                raise ValueError("mapped image changed while copying")
            destination = self.directory / copied
            if not destination.exists():
                if self.retained_bytes + count > CAPTURE_BYTES:
                    raise ValueError("retained Linux executable images exceeded the run byte bound")
                temporary.flush()
                os.link(temporary.name, destination)
                self.retained_bytes += count
        return self._remember(state, copied, destination, count)

    def _remember(self, state, value, destination, count):
        self.retained[state] = value
        return {"path": destination.relative_to(self.output).as_posix(), "sha256": value}, count

    def capture(self, child, executable):
        """Observe the executable and file-backed code at one live instant."""
        return self.capture_live(child.pid, executable, exited=lambda: child.poll() is not None,
                                 with_argv=self.with_argv)

    def capture_live(self, pid, executable, *, exited, with_argv=False):
        """Observe an owned PID whose exit can be checked before and after capture."""
        if exited():
            raise ValueError("owned child exited before image capture")
        result = self._capture(pid, executable, with_argv=with_argv)
        if exited():
            raise ValueError("owned child exited during image capture")
        return result

    def capture_stopped(self, pid, executable, *, with_argv=False):
        """Capture an owned tracee held in a kernel event stop by its waiter."""
        return self._capture(pid, executable, with_argv=with_argv)

    def _capture(self, pid, executable, *, with_argv=False):
        # A held proc directory continues to refer to this process, including
        # after exit. Relative opens cannot move to a reused numeric PID.
        process = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY)
        try:
            with os.fdopen(os.open("exe", os.O_RDONLY, dir_fd=process), "rb") as image:
                original = identity(os.fstat(image.fileno()))
                if original != identity(os.stat(executable, follow_symlinks=False)):
                    raise ValueError("owned child is not executing its staged binary")
                selected = mappings(process)
                if original not in selected:
                    raise ValueError("owned child's executable image is absent from its maps")
                binary, size = self._reference(image, original, CAPTURE_BYTES)
            loaded = {}
            files = [self._mapped_file(original, selected[original], binary)]
            remaining = CAPTURE_BYTES - size
            root = os.open("root", os.O_RDONLY | os.O_DIRECTORY, dir_fd=process)
            try:
                for key, path in selected.items():
                    if key == original:
                        continue
                    with open_mapped(root, path, key) as image:
                        reference, size = self._reference(image, key, remaining)
                    loaded[reference.get("path", os.fsdecode(path))] = reference["sha256"]
                    files.append(self._mapped_file(key, path, reference))
                    remaining -= size
            finally:
                os.close(root)
            if mappings(process) != selected or identity(os.stat("exe", dir_fd=process)) != original:
                raise ValueError("owned child's executable mappings changed during image capture")
            output = {"binary": binary, "loaded_files": loaded, "mapped_files": files}
            if with_argv:
                output["argv"] = arguments(process)
            return output
        finally:
            os.close(process)

    @staticmethod
    def _mapped_file(key, path, reference):
        return {"device": list(key[:2]), "inode": key[2], "mapped_path": os.fsdecode(path),
                "artifact": reference}
