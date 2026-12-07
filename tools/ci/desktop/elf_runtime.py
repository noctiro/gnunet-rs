"""Observe shared-object resolution on the staged GNU/Linux and FreeBSD host."""

import json
import os
from pathlib import PurePosixPath
import re
import subprocess

from package_layout import BIN, EXECUTABLE_DIRECTORIES


# FreeBSD rtld selects a separate format for names that do not begin with lib.
_FREEBSD_FORMAT = r"%o\t%p\n"
_GLIBC_MAPPING = re.compile(r"(.+) \(0x[0-9a-fA-F]+\)")
_LINUX_VDSO = "linux-vdso.so.1"
_FREEBSD_VDSO = "[vdso]"


def observation_prefix(system):
    return f"{system.upper()}_RUNTIME "


def _absolute(path):
    return isinstance(path, str) and path.startswith("/") and not any(
        ord(char) < 32 or ord(char) == 127 for char in path
    )


def _linux_path(line):
    mapping = _GLIBC_MAPPING.fullmatch(line.strip())
    if mapping is None:
        return None
    entry, = mapping.groups()
    name, arrow, path = entry.partition(" => ")
    if arrow:
        return path if name and path else None
    return "" if entry == _LINUX_VDSO else entry


def _freebsd_path(line):
    name, tab, path = line.partition("\t")
    if not (name and tab and path):
        return None
    return "" if name == path == _FREEBSD_VDSO else path


def observe(prefix, system):
    """Record dependencies reported by the host loader for the staged programs."""
    if system == "FreeBSD":
        command = ["/usr/bin/ldd", "-f", _FREEBSD_FORMAT, "-f", _FREEBSD_FORMAT]
        extract = _freebsd_path
    elif system == "Linux":
        command = ["/usr/bin/ldd"]
        extract = _linux_path
    else:
        raise ValueError(f"unsupported ELF runtime system: {system}")
    dependencies = {}
    for directory in EXECUTABLE_DIRECTORIES:
        folder = prefix / directory
        if folder.is_symlink():
            raise RuntimeError(f"expected a staged {system} executable directory: {folder}")
        programs = sorted(folder.iterdir())
        if not programs:
            raise RuntimeError(f"no staged {system} executable in {directory}")
        for binary in programs:
            if not binary.is_file() or binary.is_symlink() or not binary.stat().st_mode & 0o100:
                raise RuntimeError(f"expected a staged {system} executable: {binary}")
            trace = subprocess.run(
                [*command, binary], env={"LC_ALL": "C", "PATH": os.defpath}, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=10,
                encoding="utf-8", errors="replace",
            )
            if trace.returncode:
                raise RuntimeError(f"{binary.name}: ldd exited {trace.returncode}: {trace.stderr.strip()}")
            if trace.stderr.strip():
                raise RuntimeError(f"{binary.name}: ldd reported: {trace.stderr.strip()}")
            resolved = set()
            for line in trace.stdout.splitlines():
                path = extract(line)
                # The kernel supplies the vDSO in memory, so it has no file to report.
                if path == "":
                    continue
                if not _absolute(path) or not os.path.isfile(path):
                    raise RuntimeError(f"{binary.name}: unresolved shared object: {line!r}")
                resolved.add(path)
            if not resolved:
                raise RuntimeError(f"{binary.name}: ldd returned no shared objects")
            dependencies[binary.relative_to(prefix).as_posix()] = sorted(resolved)
    print(observation_prefix(system) + json.dumps(dependencies, separators=(",", ":")), flush=True)


def validate(rows, location, expected, system):
    """Require one successful observation of every archived executable."""
    if len(rows) != 1 or f"{BIN}/gnunet-node" not in rows[0]:
        raise ValueError(f"{location}: missing {system} runtime dependency observation")
    dependencies = rows[0]
    directories = set()
    for binary, paths in dependencies.items():
        path = PurePosixPath(binary)
        directory = path.parent.as_posix()
        if (directory not in EXECUTABLE_DIRECTORIES or path.as_posix() != binary or path.name == ".."
                or not isinstance(paths, list) or not paths
                or any(not _absolute(item) for item in paths)
                or paths != sorted(set(paths))):
            raise ValueError(f"{location}: invalid {system} runtime dependencies for {binary}")
        directories.add(directory)
    if directories != set(EXECUTABLE_DIRECTORIES) or dependencies.keys() != expected:
        raise ValueError(f"{location}: {system} runtime dependencies do not cover the staged executable inventory")
    return len(dependencies)
