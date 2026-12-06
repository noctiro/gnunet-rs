"""Qualify the ordinary imports of each staged Windows executable."""

import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from package_layout import BIN, EXECUTABLE_DIRECTORIES, windows_program_name


OBSERVATION = "WINDOWS_RUNTIME "


def observe(prefix, env):
    from windows_loader import Loader

    loader = Loader()
    programs = {}
    with TemporaryDirectory(prefix="gn-load-") as scratch:
        cwd = Path(scratch).resolve(strict=True)
        for directory in EXECUTABLE_DIRECTORIES:
            for binary in sorted((prefix / directory).iterdir()):
                relative = binary.relative_to(prefix).as_posix()
                if not windows_program_name(relative):
                    continue
                if not binary.is_file() or binary.is_symlink():
                    raise RuntimeError(f"expected a staged Windows executable: {binary}")
                try:
                    programs[relative] = loader.observe(binary, cwd, env)
                except (OSError, RuntimeError) as error:
                    raise RuntimeError(f"{relative}: {error}") from error
    validate([programs], prefix, set(programs))
    print(OBSERVATION + json.dumps(programs, separators=(",", ":")), flush=True)


def validate(rows, location, expected):
    if len(rows) != 1 or f"{BIN}/gnunet-node.exe" not in rows[0]:
        raise ValueError(f"{location}: missing Windows runtime import observation")
    programs = rows[0]
    directories = set()
    for binary, libraries in programs.items():
        path = PurePosixPath(binary)
        if path.as_posix() != binary or not windows_program_name(path) or type(libraries) is not int or libraries <= 0:
            raise ValueError(f"{location}: invalid Windows runtime imports for {binary}")
        directories.add(path.parent.as_posix())
    if directories != set(EXECUTABLE_DIRECTORIES) or programs.keys() != expected:
        raise ValueError(f"{location}: Windows runtime imports do not cover the staged executable inventory")
    return len(programs)
