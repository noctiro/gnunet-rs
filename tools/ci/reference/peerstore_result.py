"""Check the pinned C PEERSTORE disconnect outcome without granting release credit."""

from pathlib import Path

from reference.daemon_compare.peerstore_contract import (
    ACTORS, CLIENTS, CONFIG, MONITOR_BLOCKER, MONITOR_EXIT, RUNTIME_PREFIX, SERVICES, SOCKET, affected_c_source,
    configuration, database_file, unavailable_checks,
)
from campaign_artifacts import retained_bytes


def require_peer_shutdown(row, report, required, *, live):
    blocked = row["status"] == "blocked"
    if blocked:
        if not live or row.get("blocker") != MONITOR_BLOCKER or not affected_c_source(report):
            raise ValueError("unexpected C PEERSTORE shutdown blocker")
    elif row["status"] != "passed" or "blocker" in row:
        raise ValueError("invalid peer shutdown outcome")
    checks = row["checks"]
    observed = {check["name"] for check in checks}
    unavailable = unavailable_checks("c-peerstore") if blocked else set()
    expected = (required | {"one-canonical-pils-identity"}) - unavailable
    if not all(check["passed"] is True for check in checks) or unavailable & observed or not expected <= observed:
        raise ValueError("incomplete original peer checks")
    return MONITOR_EXIT if blocked else 0


def require_monitor_disconnect(directory, direction, row, report):
    if (direction != "Rust-to-C" or row.get("blocker") != MONITOR_BLOCKER or not affected_c_source(report)
            or row.get("owned_runtime_removed") is not True):
        raise ValueError("unexpected C PEERSTORE monitor blocker")
    try:
        _require_recovery(directory, direction, row, report["participants"])
    except (AttributeError, IndexError, KeyError, TypeError) as error:
        raise ValueError("malformed PEERSTORE disconnect observations") from error


def _require_recovery(directory, direction, row, participants):
    commands = row["commands"]
    checks = {check["name"]: check.get("observation") for check in row["checks"]}
    expected = tuple(name for name in ACTORS if name != "read-replacement")
    if (tuple(command["name"] for command in commands) != expected or len(checks) != len(row["checks"])
            or unavailable_checks(SERVICES[0]) & checks.keys()):
        raise ValueError("wrong PEERSTORE monitor and recovery sequence")
    runtime = Path(row["owned_runtime"])
    config = row["configuration"]
    raw = retained_bytes(directory, CONFIG, config["sha256"], 16384, "PEERSTORE")
    storage = database_file(runtime, direction)
    if (config["path"] != CONFIG or raw != configuration(runtime, storage).encode()
            or runtime.parent != Path("/tmp") or not runtime.name.startswith(RUNTIME_PREFIX)
            or type(row["owned_uid"]) is not int or row["owned_uid"] < 0):
        raise ValueError("invalid PEERSTORE runtime")
    original = checks["configured-storage-is-sqlite"]
    if original["path"] != str(storage) or original != checks["restarted-original-sqlite-database"]:
        raise ValueError("changed PEERSTORE recovery database")
    pids = set()
    epoch = None
    for index, command in enumerate(commands, 1):
        name, pid = command["name"], command["pid"]
        service = name in SERVICES
        if (type(pid) is not int or pid <= 0 or pid in pids or command["diagnostic"] is not False
                or command["owned_process_group"] is not True or command["one_shot"] is not (not service)
                or type(command["exit_code"]) is not int or command["exit_code"] != (MONITOR_EXIT if index == 1 else 0)
                or any(field in command for field in ("launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                                                       "deferred_signals", "inherited_fds", "stdin"))):
            raise ValueError(f"invalid PEERSTORE process: {name}")
        pids.add(pid)
        if service:
            epoch = pid
            argv = [participants["c_service"]["path"], "-c", str(directory.resolve() / CONFIG), "-L", "ERROR"]
            if (command["argv"] != argv or command["configuration"] != config or "timed_out" in command
                    or ("stop_signal" in command if index == 1 else command.get("stop_signal") != "SIGTERM")
                    or checks[name + "-owns-listener"] != {"pid": pid, "uid": row["owned_uid"]}):
                raise ValueError(f"unbound PEERSTORE service: {name}")
        else:
            args, answer = CLIENTS[name]
            stdout = f"{index:02d}-{name}.stdout"
            if (command["argv"] != [participants["rust_client"]["path"], str(runtime / SOCKET), *args]
                    or command["timed_out"] is not False or "stop_signal" in command or command["stdout"] != stdout
                    or (name != "monitor-replacement" and checks[name + "-original-service-alive"] != {"pid": epoch})
                    or retained_bytes(directory, stdout, command["stdout_sha256"], len(answer), name) != answer):
                raise ValueError(f"invalid PEERSTORE client observation: {name}")
