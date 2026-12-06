"""Observe the original regular SQLite file without releasing its inode."""

from contextlib import contextmanager
import os
import stat


MAGIC = b"SQLite format 3\0"


@contextmanager
def database_witness(database):
    def open_file(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(database, "rb", opener=open_file) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("SQLite storage is not a regular file")
        header = stream.read(len(MAGIC))
        if not os.path.samestat(info, database.stat(follow_symlinks=False)):
            raise ValueError("SQLite storage path changed during readback")
        yield {"path": str(database), "device": [os.major(info.st_dev), os.minor(info.st_dev)],
               "inode": info.st_ino, "header": header.hex()}


def database_open_by(process, witness):
    """Check a held SQLite inode against the actual live Linux child's descriptors."""
    if process.poll() is not None:
        return False
    # Hold the proc directory so relative lookups cannot follow a reused PID.
    task = os.open(f"/proc/{process.pid}", os.O_RDONLY | os.O_DIRECTORY)
    try:
        descriptors = os.open("fd", os.O_RDONLY | os.O_DIRECTORY, dir_fd=task)
        try:
            with os.scandir(descriptors) as entries:
                for entry in entries:
                    try:
                        info = entry.stat()
                    except FileNotFoundError:
                        continue
                    if (stat.S_ISREG(info.st_mode) and info.st_ino == witness["inode"]
                            and [os.major(info.st_dev), os.minor(info.st_dev)] == witness["device"]):
                        return process.poll() is None
        finally:
            os.close(descriptors)
    finally:
        os.close(task)
    return False
