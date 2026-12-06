"""Check that Linux FS scanner results retain the observed images and output."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from reference.daemon_compare.fs_scan_contract import (
    DEPTH_CASE, DEPTH_INPUT, DEPTH_WIRE, DEPTH_WIRE_LIMIT, HELPER, SCAN_CASES,
    scan_stdout, verify_depth_wire, verify_trace,
)
from reference.layout import FS_LIBRARY, LIBEXEC, UTIL_LIBRARY
from reference.linux_image_contract import CAPTURE_BYTES, IMAGE_COUNT, READ_BYTES


PROFILE = "fs_directory_scanner"
RECORD_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class VerifiedScan:
    """A normal scan with validated rows and paths relative to the output root."""

    trace: dict
    command: dict
    trace_path: Path
    stdout_path: Path


@dataclass(frozen=True)
class VerifiedCapture:
    """Qualified normal scans and the complete set of files used to qualify them."""

    scans: dict[str, VerifiedScan]
    artifacts: dict[Path, str]


def retained_file(directory, relative):
    if relative.anchor or not relative.parts or ".." in relative.parts:
        raise ValueError(f"invalid FS scanner artifact path: {relative}")
    if directory.is_symlink():
        raise ValueError("unexpected symlink in FS scanner artifact root")
    path = directory
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"unexpected symlink in FS scanner artifact: {relative}")
    if not path.is_file():
        raise ValueError(f"missing retained FS scanner artifact: {relative}")
    return path


def observed_path(value):
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("invalid FS scanner observed path")
    path = PurePosixPath(value)
    if path.anchor != "/" or ".." in path.parts or str(path) != value:
        raise ValueError("invalid FS scanner observed path")
    return path


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous FS scanner record fields")
    return result


class _RetainedArtifacts:
    def __init__(self, root):
        self.root = root
        self.digests = {}

    def read(self, relative, digest, maximum):
        path = retained_file(self.root, relative)
        with path.open("rb") as stream:
            raw = stream.read(maximum + 1)
        if len(raw) > maximum or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"invalid retained FS scanner artifact: {relative}")
        self.digests[relative] = digest
        return raw

    def record(self, relative, digest):
        record = json.loads(self.read(relative, digest, RECORD_BYTES), object_pairs_hook=unique_fields)
        if not isinstance(record, dict):
            raise ValueError(f"invalid FS scanner record: {relative}")
        return record

    def named_record(self, reference, relative, *, base=Path()):
        if not isinstance(reference, dict) or reference.get("path") != relative.as_posix():
            raise ValueError(f"missing FS scanner record reference: {base / relative}")
        return self.record(base / relative, reference.get("sha256"))

    def image(self, relative, digest, maximum):
        path = retained_file(self.root, relative)
        size = path.stat().st_size
        if not 0 < size <= maximum:
            raise ValueError(f"invalid retained FS scanner image: {relative}")
        remaining = size
        actual = hashlib.sha256()
        with path.open("rb") as stream:
            while remaining and (chunk := stream.read(min(remaining, READ_BYTES))):
                actual.update(chunk)
                remaining -= len(chunk)
            if remaining or stream.read(1) or actual.hexdigest() != digest:
                raise ValueError(f"invalid retained FS scanner image: {relative}")
        self.digests[relative] = digest
        return size


def official_libraries(reference, probe):
    prefix, profile = reference.get("prefix"), reference.get(PROFILE)
    if not isinstance(prefix, str) or not Path(prefix).is_absolute() or not isinstance(profile, dict):
        raise ValueError("missing FS scanner reference library inputs")
    inputs, fs, base = probe.get("inputs"), profile.get("libraries"), reference.get("libraries")
    if not (isinstance(inputs, dict) and isinstance(fs, list) and isinstance(base, list)):
        raise ValueError("missing FS scanner reference library inputs")
    libdir = Path(prefix) / "lib"
    result = {}
    for family, rows in ((FS_LIBRARY, fs), (UTIL_LIBRARY, base)):
        alias = libdir / (family[1] + ".so")
        digest = inputs.get(str(alias))
        originals = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("path"), str):
                raise ValueError("invalid FS scanner reference library entry")
            path = Path(row["path"])
            if (path.parent == libdir and (path == alias or path.name.startswith(alias.name + "."))
                    and row.get("symlink") is False and row.get("sha256") == digest):
                originals.append(path)
        if (not valid_digest(digest) or len(originals) != 1
                or not any(row.get("path") == str(alias) and row.get("sha256") == digest for row in rows)):
            raise ValueError(f"FS scanner probe did not link an official library: {alias.name}")
        result[originals[0]] = digest
    return result


def require_retained_images(artifacts, directory, trace):
    seen = set()
    remaining = CAPTURE_BYTES
    for role in ("caller", "helper"):
        actor = trace[role]
        for phase in actor["images"].values():
            maps = phase.get("mapped_files")
            if not isinstance(maps, list) or not 0 < len(maps) <= IMAGE_COUNT:
                raise ValueError(f"missing FS scanner maps: {role}")
            loaded = {}
            for index, entry in enumerate(maps):
                image = entry.get("artifact") if isinstance(entry, dict) else None
                expected = image.get("sha256") if isinstance(image, dict) else None
                if not valid_digest(expected):
                    raise ValueError("invalid FS scanner content-addressed image reference")
                location = Path("runtime-images") / expected
                if image.get("path") != location.as_posix():
                    raise ValueError("invalid FS scanner content-addressed image reference")
                if index:
                    loaded[image["path"]] = expected
                elif entry.get("mapped_path") != actor["program"] or image != phase["binary"]:
                    raise ValueError(f"wrong executable in FS scanner maps: {role}")
                if expected in seen:
                    continue
                remaining -= artifacts.image(directory / location, expected, remaining)
                seen.add(expected)
            if loaded != phase.get("loaded_files"):
                raise ValueError(f"FS scanner dependency index disagrees with the maps: {role}")


def command_stdout(artifacts, directory, command, expected_argv, *, code, limit, wrapped=False):
    name, argv = command.get("stdout"), command.get("argv")
    if (not isinstance(name, str) or not name or name in (".", "..") or Path(name).name != name
            or not isinstance(argv, list) or (argv[-len(expected_argv):] if wrapped else argv) != expected_argv
            or type(command.get("exit_code")) is not int or command["exit_code"] != code
            or command.get("timed_out") is not False or command.get("owned_process_group") is not True
            or command.get("one_shot") is not True or command.get("diagnostic") is not False):
        raise ValueError(f"{command['name']}: invalid FS scanner command outcome")
    return artifacts.read(directory / name, command.get("stdout_sha256"), limit)


def require_fs_scan_result(output, direction, row, report, *, relocated=False) -> VerifiedCapture:
    """Verify retained files locally and the Linux process paths at capture time."""
    if direction != "C-to-Rust":
        raise ValueError("invalid FS scanner comparison direction")
    artifacts = _RetainedArtifacts(output)
    probe = artifacts.named_record(report.get("c_probe_build"), Path("c-probe/build-result.json"))
    reference_digest = report.get("reference_receipt_sha256")
    reference = artifacts.record(Path("reference-build.json"), reference_digest)
    reference_input = probe.get("reference_receipt")
    if (probe.get("kind") != "local-fs-directory-scanner-build" or probe.get("status") != "passed"
            or not isinstance(reference_input, dict) or reference_input.get("sha256") != reference_digest
            or reference.get("kind") != report["reference_build_kind"] or reference.get("status") != "passed"
            or reference.get("source_unchanged") is not True):
        raise ValueError("invalid FS scanner build receipts")
    libraries = official_libraries(reference, probe)

    actors = report.get("participants")
    c_actor = probe.get("executable")
    c_location = Path("c-probe") / PROFILE
    if (not isinstance(actors, dict) or actors.keys() != {"c_probe", "rust_helper"}
            or not isinstance(c_actor, dict) or c_actor != actors["c_probe"]
            or not valid_digest(c_actor.get("sha256"))):
        raise ValueError("invalid built FS scanner caller")
    captured_binary = observed_path(c_actor.get("path"))
    if (captured_binary.parts[-2:] != c_location.parts
            or (not relocated and str(captured_binary) != (output / c_location).resolve().as_posix())):
        raise ValueError("invalid built FS scanner caller")
    artifacts.image(c_location, c_actor["sha256"], CAPTURE_BYTES)
    rust_actor = actors["rust_helper"]
    helper_digest = rust_actor.get("sha256") if isinstance(rust_actor, dict) else None
    if not valid_digest(helper_digest) or row.get("installed_helper_sha256") != helper_digest:
        raise ValueError("invalid built FS scanner helper")

    directory = Path(direction)
    observations, commands = row.get("process_observations"), row.get("commands")
    if not isinstance(observations, dict) or observations.keys() != SCAN_CASES.keys():
        raise ValueError("missing FS scanner process observations")
    expected_commands = {*SCAN_CASES, DEPTH_WIRE}
    if not isinstance(commands, list) or len(commands) != len(expected_commands) or any(
            not isinstance(command, dict) or not isinstance(command.get("name"), str) for command in commands):
        raise ValueError("missing FS scanner command observations")
    by_case = {command["name"]: command for command in commands}
    if by_case.keys() != expected_commands:
        raise ValueError("missing FS scanner command observations")

    root = captured_binary.parents[1] / direction
    installed_helper = None
    verified = {}
    for case in SCAN_CASES:
        images = Path(case + "-images")
        trace_path = images / "processes.json"
        trace = artifacts.named_record(observations[case], trace_path, base=directory)
        verify_trace(trace, case=case, caller_digest=c_actor["sha256"], helper_digest=helper_digest,
                     libraries=libraries)
        executable = observed_path(trace["helper"]["program"])
        # The private installation is deleted after scanning, so prove its
        # expected libexec location from the observed process record.
        location = executable.relative_to(root).parts if executable.is_relative_to(root) else ()
        if (trace["caller"]["program"] != str(captured_binary) or not location
                or location[1:] != (Path("install") / LIBEXEC / HELPER).parts
                or not location[0].startswith("gn-fs-scan-")
                or (installed_helper is not None and executable != installed_helper)):
            raise ValueError(f"{case}: unexpected FS scanner executable path")
        installed_helper = executable
        caller_args = trace["caller"]["images"]["executed"]["argv"]
        input_path = observed_path(caller_args[2])
        if input_path.parent != root / location[0]:
            raise ValueError(f"{case}: unexpected FS scanner fixture path")
        require_retained_images(artifacts, directory / images, trace)
        suffix = ["--output", str(root / images), "--helper", str(executable), "--", *caller_args]
        expected = scan_stdout(case)
        command = by_case[case]
        actual = command_stdout(artifacts, directory, command, suffix, code=0, limit=len(expected), wrapped=True)
        if actual != expected:
            raise ValueError(f"{case}: retained FS scanner output disagrees with the expected outcome")
        if case == DEPTH_CASE:
            if input_path.name != DEPTH_INPUT:
                raise ValueError(f"{case}: unexpected FS scanner fixture path")
            wire = command_stdout(artifacts, directory, by_case[DEPTH_WIRE],
                                  [str(executable), str(input_path), "-"], code=2, limit=DEPTH_WIRE_LIMIT)
            verify_depth_wire(wire, input_path)
        else:
            verified[case] = VerifiedScan(trace, command, directory / trace_path, directory / command["stdout"])
    return VerifiedCapture(verified, artifacts.digests)
