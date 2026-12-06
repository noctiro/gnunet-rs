"""Measure the visible SQLite file family once its service group has stopped."""

from pathlib import Path
from stat import S_ISREG


METRICS = ("sqlite_logical_bytes", "sqlite_allocated_bytes")


def snapshot(database: Path) -> dict:
    files = {}
    for role, suffix in (("database", ""), ("rollback_journal", "-journal"),
                         ("wal", "-wal"), ("shared_memory", "-shm")):
        path = database.with_name(database.name + suffix)
        try:
            info = path.lstat()
        except FileNotFoundError:
            if suffix:
                continue
            raise
        if not S_ISREG(info.st_mode):
            raise ValueError(f"SQLite {role} is not a regular file: {path}")
        blocks = getattr(info, "st_blocks", None)
        # Linux, Darwin and FreeBSD report st_blocks in 512-byte units.
        files[role] = {"name": path.name, "logical_bytes": info.st_size,
                       "allocated_bytes": None if blocks is None else blocks * 512}

    allocation = [entry["allocated_bytes"] for entry in files.values()]
    return {"files": files,
            "sqlite_logical_bytes": sum(entry["logical_bytes"] for entry in files.values()),
            "sqlite_allocated_bytes": None if None in allocation else sum(allocation)}
