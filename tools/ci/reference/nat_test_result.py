"""Verify the actual client and service observations for a direct NAT-TEST case."""

from pathlib import Path
import re

from reference.daemon_compare.nat_test_contract import (
    CLIENT, CONFIG, LOOPBACK, MAX_TRANSCRIPT_BYTES, NAT_CASES, NAT_EXIT_BLOCKER, REGISTRATION,
    REQUIRED_CHECKS, RUNTIME_PREFIX, SECTION, SERVER, SUCCESS_LINE,
    affected_c_source, challenge_received, configuration, reaped_after_timeout,
)
from campaign_artifacts import retained_bytes


def verify_target(directory, row):
    target = row.get("target")
    prefix = LOOPBACK + ":"
    port = target.removeprefix(prefix) if isinstance(target, str) and target.startswith(prefix) else ""
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        raise ValueError("expected a nonzero direct NAT-TEST loopback target")
    config = row.get("configuration")
    if not isinstance(config, dict) or config.get("path") != CONFIG:
        raise ValueError("missing NAT-TEST configuration")
    raw = retained_bytes(directory, config.get("path"), config.get("sha256"), 16_384, "NAT-TEST")
    runtime = row.get("owned_runtime")
    if (not isinstance(runtime, str)
            or re.fullmatch(r"/tmp/" + re.escape(RUNTIME_PREFIX) + r"[a-z0-9_]+", runtime) is None
            or raw != configuration(Path(runtime), port)):
        raise ValueError("NAT-TEST target does not match the retained configuration")
    return config


def command_rows(original_directory, row, config, c_client, protocol, participants, checks):
    commands = row.get("commands")
    roles = {
        CLIENT: "c_client" if c_client else "rust_client",
        REGISTRATION: "rust_nat",
        SERVER: "rust_service" if c_client else "c_service",
    }
    if not isinstance(participants, dict) or participants.keys() != {
            "c_client", "c_service", "rust_client", "rust_service", "rust_nat"}:
        raise ValueError("missing bound NAT-TEST participants")
    if not isinstance(commands, list) or len(commands) != len(roles):
        raise ValueError("expected three owned NAT-TEST processes")
    result = {}
    pids = set()
    config_path = str(original_directory / config["path"])
    for command in commands:
        name = command.get("name") if isinstance(command, dict) else None
        if (not isinstance(name, str) or name not in roles or name in result
                or command.get("owned_process_group") is not True
                or command.get("diagnostic") is not False
                or command.get("one_shot") is not (name == CLIENT)
                or command.get("configuration") != config
                or any(field in command for field in ("launch_failure", "interrupted", "deferred_signals"))
                or type(command.get("exit_code")) is not int):
            raise ValueError(f"invalid NAT-TEST process observation for {name}")
        pid = command.get("pid")
        if type(pid) is not int or pid <= 0 or pid in pids:
            raise ValueError(f"invalid NAT-TEST process identity for {name}")
        pids.add(pid)
        participant = participants[roles[name]]
        executable = participant.get("path") if isinstance(participant, dict) else None
        if not isinstance(executable, str) or not Path(executable).is_absolute():
            raise ValueError(f"missing bound NAT-TEST executable for {name}")
        argv = [executable, "-c", config_path, "-L", "INFO" if name == CLIENT and c_client else "ERROR"]
        if name == CLIENT:
            argv.extend(["--section", SECTION, f"--{protocol}"])
        if command.get("argv") != argv:
            raise ValueError(f"wrong NAT-TEST command for {name}")
        result[name] = command
    for name in (REGISTRATION, SERVER):
        service = result[name]
        peer = checks[f"{name}-owns-listener"].get("observation")
        if (not isinstance(peer, dict) or type(peer.get("pid")) is not int or peer["pid"] != service["pid"]
                or type(peer.get("uid")) is not int or peer["uid"] <= 0 or peer["uid"] != row.get("owned_uid")):
            raise ValueError(f"NAT-TEST listener does not belong to {name}")
        if (service["exit_code"] != 0 or service.get("stop_signal") != "SIGTERM"
                or service.get("forced_kill") or service.get("forced_cleanup")):
            raise ValueError(f"NAT-TEST service did not exit on request: {name}")
    return result[CLIENT]


def require_nat_test_result(directory, case, row, checks, report, *, original_directory=None):
    direction, protocol = NAT_CASES[case]
    if (row.get("direction"), row.get("protocol")) != (direction, protocol):
        raise ValueError(f"{case}: incorrect NAT-TEST direction or protocol")
    c_client = direction == "C-to-Rust"
    blocked = row.get("status") == "blocked"
    if blocked:
        if (not c_client or row.get("blocker") != NAT_EXIT_BLOCKER
                or not affected_c_source(report["reference_build_kind"], report.get("upstream"))):
            raise ValueError(f"{case}: unexpected NAT-TEST lifecycle blocker")
    elif row.get("status") != "passed" or "blocker" in row:
        raise ValueError(f"{case}: unexpected NAT-TEST outcome {row.get('status')!r}")

    expected = REQUIRED_CHECKS | {f"{CLIENT}-reaped" if blocked else f"{CLIENT}-exit"}
    if c_client:
        expected.add("single-challenge-result")
    observed = {check["name"]: check for check in checks if isinstance(check.get("name"), str)}
    if len(observed) != len(checks):
        raise ValueError(f"{case}: unnamed or duplicate NAT-TEST observations")
    if missing := expected - observed.keys():
        raise ValueError(f"{case}: missing NAT-TEST observations {sorted(missing)}")

    config = verify_target(directory, row)
    original_directory = directory.resolve() if original_directory is None else original_directory
    client = command_rows(original_directory, row, config, c_client, protocol, report.get("participants"), observed)

    if c_client:
        outcome = row.get("client_outcome")
        natural_exit = outcome.get("natural_exit") if isinstance(outcome, dict) else None
        observation = observed["challenge-received"].get("observation")
        if (not isinstance(outcome, dict) or outcome.get("challenge_callback") is not True
                or not isinstance(observation, dict) or observation.get("expected") != SUCCESS_LINE
                or observation.get("actual_line") not in (SUCCESS_LINE, SUCCESS_LINE + "\r")
                or (natural_exit != "timeout" if blocked else type(natural_exit) is not int or natural_exit != 0)):
            raise ValueError(f"{case}: missing NAT-TEST callback or natural exit state")
    if blocked:
        if f"{CLIENT}-exit" in observed or not reaped_after_timeout(client):
            raise ValueError(f"{case}: missing NAT-TEST timeout or reaped client")
    elif (client["exit_code"] != 0 or client.get("timed_out") is not False or client.get("forced_cleanup")
          or client.get("forced_kill") or client.get("stop_signal") or f"{CLIENT}-reaped" in observed):
        raise ValueError(f"{case}: NAT-TEST client did not exit naturally")

    stdout = retained_bytes(directory, client.get("stdout"), client.get("stdout_sha256"),
                            MAX_TRANSCRIPT_BYTES, "NAT-TEST")
    if not challenge_received(stdout):
        raise ValueError(f"{case}: retained NAT-TEST client transcript has no matching challenge")
    return blocked
