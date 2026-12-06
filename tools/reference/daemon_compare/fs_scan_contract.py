"""Observations required for the official directory scanner comparison."""

import os
from pathlib import Path
import signal
from struct import Struct


HELPER = "gnunet-helper-fs-publish"
TITLE = "Publication fixture"
DEPTH_CASE = DEPTH_INPUT = "depth-limit"
DEPTH_WIRE = "depth-limit-wire"
DEPTH_DIRECTORY_COUNT = 65  # Root plus the 64 supported levels; the innermost is nonempty.
DEPTH_WIRE_LIMIT = 64 * 1024
HEADER = Struct("!HH")
# Official GNUnet FS publish-helper message assignments.
FILE, DIRECTORY, ERROR = 420, 421, 422
COUNTED, METADATA, FINISHED = 424, 425, 426
SCAN_CASES = {
    "single": (1, 0, 0, "disabled"),
    "tree": (3, 3, 1, "disabled"),
    "empty": (0, 1, 0, "disabled"),
    "metadata": (1, 0, 0, "native"),
    DEPTH_CASE: (0, DEPTH_DIRECTORY_COUNT, 0, "disabled"),
}


def scan_arguments(case, path):
    extra = {"metadata": (TITLE,), DEPTH_CASE: (str(DEPTH_DIRECTORY_COUNT),)}
    return (str(path), *extra.get(case, ()))


def scan_stdout(case):
    if case == DEPTH_CASE:
        return (f"SCAN {case} error=internal-error partial-tree=discarded "
                f"directories={DEPTH_DIRECTORY_COUNT}\n").encode("ascii")
    files, directories, skipped, mode = SCAN_CASES[case]
    return (f"SCAN {case} finished=1 files={files} directories={directories} "
            f"skipped={skipped} metadata={mode}\n").encode("ascii")


def verify_depth_wire(raw, input_path):
    """Check every progress frame and the one header-only ERROR from the helper."""
    if not 0 < len(raw) <= DEPTH_WIRE_LIMIT:
        raise ValueError("invalid FS depth-limit wire size")
    offset = 0
    path = input_path
    for _ in range(DEPTH_DIRECTORY_COUNT):
        payload = os.fsencode(path) + b"\0"
        size = HEADER.size + len(payload)
        if (offset + size > len(raw) or HEADER.unpack_from(raw, offset) != (size, DIRECTORY)
                or raw[offset + HEADER.size:offset + size] != payload):
            raise ValueError("invalid FS depth-limit directory progress frame")
        offset += size
        path /= "d"
    if raw[offset:] != HEADER.pack(HEADER.size, ERROR):
        raise ValueError("FS depth-limit stream must end with exactly one empty ERROR frame")


def verify_trace(trace, *, case, caller_digest, helper_digest, libraries):
    """Bind actual process lifecycles to the configured comparison participants."""
    try:
        if type(trace["schema"]) is not int or trace["schema"] != 1:
            raise ValueError("unsupported scanner trace schema")
        caller, helper = trace["caller"], trace["helper"]
        caller_pid, helper_pid = caller["pid"], helper["pid"]
        if any(type(pid) is not int or pid <= 0 for pid in (caller_pid, helper_pid)) or caller_pid == helper_pid:
            raise ValueError("scanner trace must contain two distinct process identities")
        for actor, digest, phases in (
            (caller, caller_digest, {"executed", "launching_helper", "exiting"}),
            (helper, helper_digest, {"executed", "exiting"}),
        ):
            if set(actor["images"]) != phases:
                raise ValueError("missing or unexpected scanner image observation")
            if any(image["binary"]["sha256"] != digest for image in actor["images"].values()):
                raise ValueError("observed executable does not match its build")
        caller_argv = caller["images"]["executed"]["argv"]
        helper_argv = helper["images"]["executed"]["argv"]
        input_path = caller_argv[2]
        helper_path = Path(helper["program"])
        native = SCAN_CASES[case][3] == "native"
        if (not Path(caller["program"]).is_absolute() or not Path(input_path).is_absolute()
                or not helper_path.is_absolute() or helper_path.name != HELPER
                or caller_argv != [caller["program"], case, *scan_arguments(case, input_path)]
                or helper_argv != [HELPER, input_path, *([] if native else ["-"])]):
            raise ValueError("scanner executed with different fixture arguments")
        for phase in ("launching_helper", "exiting"):
            loaded = {Path(row["mapped_path"]): row["artifact"]["sha256"]
                      for row in caller["images"][phase]["mapped_files"]}
            if any(loaded.get(path) != digest for path, digest in libraries.items()):
                raise ValueError("caller did not load the official scan libraries")
        term = [{"pid": helper_pid, "sender_pid": caller_pid}]
        events = trace["sigterm"]
        caller_exit = caller["exit_code"]
        if type(caller_exit) is not int or caller_exit != 0 or events not in ([], term):
            raise ValueError("unexpected scanner caller termination")
        exit_code = helper["exit_code"]
        natural_exit = 2 if case == DEPTH_CASE else 0
        if type(exit_code) is not int or not (exit_code == natural_exit or (exit_code == -signal.SIGTERM and events == term)):
            raise ValueError(f"unexpected scanner helper exit {exit_code}")
    except (AttributeError, KeyError, IndexError, TypeError) as error:
        raise ValueError("malformed scanner process trace") from error
