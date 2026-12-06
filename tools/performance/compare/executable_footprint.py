"""Summarize executable bytes already recorded by verified performance cases."""

from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
import re


EXECUTABLE_NAME = re.compile(r"gnunet-[A-Za-z0-9_-]+(?:\.exe)?")
SHA256 = re.compile(r"[0-9a-f]{64}")
HOST_PART = re.compile(r"[A-Za-z0-9_.-]+")


def mapping(value):
    return value if isinstance(value, dict) else {}


@dataclass(frozen=True, order=True)
class Executable:
    sha256: str
    size: int


@dataclass(frozen=True, order=True)
class Pair:
    name: str
    system: str
    machine: str
    c: Executable
    rust: Executable


def executables(participants, roles, path_type):
    found = {}
    for role in roles:
        entry = mapping(participants.get(role))
        path, sha256, size = (entry.get(field) for field in ("path", "sha256", "file_bytes"))
        if not isinstance(path, str) or not isinstance(sha256, str) or not SHA256.fullmatch(sha256):
            continue
        if type(size) is not int or not 0 < size < (1 << 63):
            continue
        path = path_type(path)
        if path.is_absolute() and EXECUTABLE_NAME.fullmatch(path.name):
            found.setdefault(path.name, set()).add(Executable(sha256, size))
    return found


def pairs(report):
    report = mapping(report)
    if (type(report.get("schema")) is not int or report["schema"] not in (1, 2)
            or report.get("status") != "passed" or report.get("inputs_verified") is not True
            or "failure" in report or "input_failure" in report
            or mapping(report.get("reference_build")).get("build_type") != "release"):
        return
    host = mapping(report.get("host"))
    system, machine = host.get("system"), host.get("machine")
    if any(not isinstance(part, str) or not HOST_PART.fullmatch(part) for part in (system, machine)):
        return
    participants = mapping(report.get("participants"))
    rust_builds = mapping(report.get("rust_build"))
    path_type = PureWindowsPath if system == "Windows" else PurePosixPath
    # A shared executable name identifies the matched command or standalone
    # service even when their invocation roles differ within a workload.
    official = executables(participants, (key for key in participants if key.startswith("c_")), path_type)
    native = executables(participants, (key for key in rust_builds if key.startswith("rust_")), path_type)
    for name in official.keys() & native.keys():
        if len(official[name]) == len(native[name]) == 1:
            (c,), (rust,) = official[name], native[name]
            if c.sha256 != rust.sha256:
                yield Pair(name, system, machine, c, rust)


def render_pairs(pairs):
    unique = sorted(set(pairs))
    if not unique:
        return ""
    names = Counter((pair.name, pair.system, pair.machine) for pair in unique)
    lines = [
        "## Executable footprint", "",
        "| Executable | Host | Official C (bytes) | Rust (bytes) | Rust / C |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for pair in unique:
        key = (pair.name, pair.system, pair.machine)
        label = f"`{pair.name}`"
        if names[key] > 1:
            label += f" (`{pair.c.sha256[:12]}` / `{pair.rust.sha256[:12]}`)"
        lines.append(f"| {label} | {pair.system} / {pair.machine} | {pair.c.size:,} | {pair.rust.size:,} | "
                     f"{pair.rust.size / pair.c.size:.3g}× |")
    lines.extend(("", "Sizes are logical bytes of the recorded release executables, with their original linking and "
                  "symbol policies. Shared libraries, assets and filesystem allocation are outside this measurement.",
                  ""))
    return "\n".join(lines)
