"""Paths shared by archive staging, extraction and native loader checks."""

from pathlib import PurePosixPath
import re
import tarfile
from zipfile import BadZipFile, ZipFile


ARCHIVE_ROOT = "gnunet-node"
BIN = "bin"
LIBEXEC = "lib/gnunet/libexec"
EXECUTABLE_DIRECTORIES = (BIN, LIBEXEC)
ELF_RUNTIME_SYSTEMS = frozenset({"FreeBSD", "Linux"})
RUNTIME_INVENTORY_SYSTEMS = ELF_RUNTIME_SYSTEMS | {"Windows"}
WINDOWS_EXECUTABLE = re.compile(r"[a-zA-Z0-9_.-]+\.exe", re.IGNORECASE)


def windows_program_name(path):
    path = PurePosixPath(path)
    return path.parent.as_posix() in EXECUTABLE_DIRECTORIES and WINDOWS_EXECUTABLE.fullmatch(path.name) is not None


def _zip_programs(archive):
    try:
        with ZipFile(archive) as bundle:
            names = []
            for item in bundle.infolist():
                relative = item.filename.removeprefix(f"{ARCHIVE_ROOT}/")
                if relative != item.filename and not item.is_dir() and windows_program_name(relative):
                    names.append(relative)
    except BadZipFile as error:
        raise ValueError(f"{archive}: invalid Windows package ZIP") from error
    if len(names) != len({name.lower() for name in names}):
        raise ValueError(f"{archive}: duplicate Windows executable paths")
    return frozenset(names)


def _inspect_tar_members(archive, members, programs):
    directories = {PurePosixPath(ARCHIVE_ROOT, directory) for directory in EXECUTABLE_DIRECTORIES}
    ancestors = directories | {ancestor for directory in directories for ancestor in directory.parents}
    for member in members:
        path = PurePosixPath(member.name)
        if not path.is_relative_to(ARCHIVE_ROOT) or ".." in path.parts or path.as_posix() != member.name:
            raise ValueError(f"{archive}: noncanonical package path: {member.name!r}")
        if path in ancestors and not member.isdir():
            raise ValueError(f"{archive}: expected a real directory: {member.name}")
        if path.parent in directories:
            if not member.isfile() or not member.size or not member.mode & 0o100:
                raise ValueError(f"{archive}: expected a regular executable: {member.name}")
            relative = path.relative_to(ARCHIVE_ROOT).as_posix()
            if relative in programs:
                raise ValueError(f"{archive}: duplicate executable path: {relative}")
            programs.add(relative)
        elif any(directory in path.parents for directory in directories):
            raise ValueError(f"{archive}: unexpected nested executable path: {member.name}")
        yield member


def extract_tar(archive, destination, system):
    """Extract the archive and collect its ELF program paths in the same pass."""
    if not hasattr(tarfile, "data_filter"):
        raise RuntimeError("desktop archive extraction requires Python with tarfile.data_filter (3.11.4 or newer)")
    with tarfile.open(archive, "r:gz") as bundle:
        if system not in ELF_RUNTIME_SYSTEMS:
            bundle.extractall(destination, filter="data")
            return None
        programs = set()
        bundle.extractall(destination, members=_inspect_tar_members(archive, bundle, programs), filter="data")
        return frozenset(programs)


def archive_programs(archive, system):
    """Read the native runtime inventory from archive metadata without extracting it."""
    if system not in RUNTIME_INVENTORY_SYSTEMS:
        return None
    if archive is None:
        raise ValueError(f"{system} foreground evidence requires the exact archive")
    if system == "Windows":
        return _zip_programs(archive)
    programs = set()
    with tarfile.open(archive, "r|gz") as bundle:
        for _ in _inspect_tar_members(archive, bundle, programs):
            pass
    return frozenset(programs)
