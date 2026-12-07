"""Replay one private Unix NAT registration direction from retained observations."""

from pathlib import PurePosixPath
import re

from reference.linux_image_mappings import DIGEST, absolute_path, snapshot_mappings
from .nat_contract import (
    CHECKPOINTS, CHECK_SEQUENCE, COMMANDS, CONFIG, DIRECTIONS, FIXTURES, IDLE, MONITOR, PROFILE,
    RUNTIME_PREFIX, RUN_KIND, SERVICES, SOCKET, case_directory, profile_fields,
)


def require(condition, detail):
    if not condition:
        raise ValueError("NAT registration: " + detail)


def hex_value(value, pattern=DIGEST):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def absolute(value):
    require(absolute_path(value), "expected original absolute Linux path")
    return PurePosixPath(value)


def run_header(report, origin, *, profile=PROFILE):
    require(type(report["schema"]) is int and report["schema"] == 1 and report["kind"] == RUN_KIND
            and report["reference_profile"] == PROFILE and report["reference_build_kind"] == origin
            and report["status"] == "passed" and not {"failure", "blockers"} & report.keys()
            and report["directions"].keys() == DIRECTIONS.keys(), "incomplete two-direction comparison")
    declared = {"comparison_profile": report["comparison_profile"]} if "comparison_profile" in report else {}
    require(declared == profile_fields(profile), "wrong NAT comparison profile")
    return absolute(report["run_directory"])


def run_participants(report):
    participants = report["participants"]
    roles = {role for pair in DIRECTIONS.values() for role in pair}
    require(participants.keys() == roles and all(
        actor.keys() == {"path", "sha256"} and absolute_path(actor["path"]) and hex_value(actor["sha256"])
        for actor in participants.values()
    ) and all(len({actor[field] for actor in participants.values()}) == len(roles) for field in ("path", "sha256")),
        "invalid or reused actor identity")
    require(hex_value(report["source_revision"], re.compile(r"[0-9a-f]{40}")), "missing Rust source revision")
    return participants


def require_direction(read, row, direction, participants, original, *, profile=PROFILE, require_images=True):
    """Replay one direction. Return only the processes with live image observations."""
    fixture = FIXTURES[profile]
    observed = []
    client, service = DIRECTIONS[direction]
    require(row.get("status") == "passed" and not {"failure", "blocker"} & row.keys()
            and row["actors"] == {"client": client, "service": service} and row["cleanup_errors"] == [],
            "wrong direction or unsuccessful cleanup: " + direction)
    require(tuple(check["name"] for check in row["checks"]) == CHECK_SEQUENCE
            and all(check["passed"] is True for check in row["checks"]), "missing, reordered or failed observations")
    checks = {check["name"]: check for check in row["checks"]}
    runtime = absolute(row["owned_runtime"])
    require(runtime.parent == PurePosixPath("/tmp") and runtime.name.startswith(RUNTIME_PREFIX)
            and len(str(runtime / SOCKET).encode()) < 108, "wrong private runtime socket")
    cfg = row["configuration"]
    require(cfg["path"] == CONFIG and read(cfg, 8192)
            == fixture.configuration(runtime).encode("utf-8"), "wrong retained configuration")

    commands = row["commands"]
    require(tuple(command["name"] for command in commands) == COMMANDS, "wrong command or epoch sequence")
    uid, pids = row["owned_uid"], [command["pid"] for command in commands]
    require(type(uid) is int and uid >= 0 and all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(COMMANDS), "invalid owned process identities")
    for index, command in enumerate(commands, 1):
        name = command["name"]
        one_shot = name == IDLE
        role = service if name in SERVICES else client
        actor = participants[role]
        argv = [actor["path"], *fixture.options(name, original / CONFIG)]
        require(command["argv"] == argv and command["configuration"] == cfg
                and command["owned_process_group"] is True and command["diagnostic"] is False
                and command["one_shot"] is one_shot and type(command["exit_code"]) is int and command["exit_code"] == 0
                and command.get("stop_signal") == (None if one_shot else "SIGTERM")
                and command.get("timed_out") is (False if one_shot else None)
                and not {"launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                         "deferred_signals", "inherited_fds", "stdin"} & command.keys(),
                "unclean or wrong command for " + name)
        exit_check = name + ("-exit" if one_shot else "-graceful-exit")
        require(checks[exit_check].get("observation") == {"actual": 0, "expected": 0}, "wrong exit for " + name)
        for channel in ("stdout", "stderr"):
            log = f"{index:02d}-{name}.{channel}"
            require(command[channel] == log, "uncorrelated process log: " + name)
            limit = fixture.transcript_limit() if name == MONITOR and channel == "stdout" else 64 * 1024
            raw = read({"path": log, "sha256": command[channel + "_sha256"]}, limit)
            if channel == "stdout" and name in (IDLE, MONITOR):
                expected = fixture.transcript() if name == MONITOR else b""
                require(raw.replace(b"\r\n", b"\n") == expected, "incorrect callback transcript for " + name)
        if one_shot:
            require(not any(phase in command for phase in CHECKPOINTS), "one-shot caller claims live images")
            continue
        if name in SERVICES:
            require(checks[name + "-owns-listener"].get("observation") == {"pid": command["pid"], "uid": uid},
                    "wrong Unix listener owner for " + name)
        if not require_images:
            continue
        before, after = (command.get(phase) for phase in CHECKPOINTS)
        require(isinstance(before, dict) and before == after and before.get("argv") == argv,
                "missing or changed live image or argv for " + name)
        mappings = snapshot_mappings(before, actor)
        observed.append((name, role, before, mappings))
    for check, line in fixture.callbacks().items():
        witness = checks[check]["observation"]
        require(witness.get("expected") == line and witness.get("actual_line") in (line, line + "\r"),
                "wrong callback observation for " + check)
    return observed


def direction_ref(direction, ref, *, profile=PROFILE):
    name = ref["path"]
    require(PurePosixPath(name).name == name and name not in ("", ".", ".."),
            "invalid case artifact name")
    return {"path": f"{case_directory(direction, profile=profile)}/{name}", "sha256": ref["sha256"]}


def retained_references(row, direction, *, profile=PROFILE):
    """List this direction's logs and configuration, and the live image refs."""
    yield direction_ref(direction, row["configuration"], profile=profile)
    for command in row["commands"]:
        for channel in ("stdout", "stderr"):
            yield direction_ref(direction, {"path": command[channel], "sha256": command[channel + "_sha256"]},
                                profile=profile)
        for checkpoint in CHECKPOINTS:
            if checkpoint in command:
                for item in command[checkpoint]["mapped_files"]:
                    yield item["artifact"]


def verify_libraries(mappings, c_actor, libraries):
    known = set(libraries.values())
    mapped = {path: ref["sha256"] for path, ref in mappings[1:] if
              PurePosixPath(path).name.startswith("libgnunet") or ref["sha256"] in known}
    require((c_actor and any(PurePosixPath(path).name.startswith("libgnunetutil.") for path in mapped)
             and all(libraries.get(path) == digest for path, digest in mapped.items()))
            or (not c_actor and not mapped), "unexpected GNUnet libraries mapped")
    return mapped
