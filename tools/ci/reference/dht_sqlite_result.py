"""Verify the retained evidence for one exact DHT SQLite restart case."""

import configparser
from pathlib import Path
import re

from reference.daemon_compare.dht_contract import (
    DHT_SQLITE_CASES, HELLO, TEST_KEY, TEST_MONITOR_ARGS, get_arguments, put_arguments, test_get_line, test_result,
)

from campaign_artifacts import retained_bytes


PROFILE = "DHT SQLite"


def configuration(directory, record, mode):
    if not isinstance(record, dict):
        raise ValueError("missing DHT SQLite configuration")
    raw = retained_bytes(directory, record.get("path"), record.get("sha256"), 16_384, PROFILE)
    values = configparser.ConfigParser(interpolation=None)
    try:
        values.read_string(raw.decode("utf-8"))
        runtime = Path(values["PATHS"]["GNUNET_USER_RUNTIME_DIR"])
        if (values["dhtcache"]["DATABASE"] == "sqlite" and
                values["datacache-sqlite"]["IN_MEMORY"] == ("YES" if mode == "memory" else "NO")
                and runtime.is_absolute() and ".." not in runtime.parts
                and Path(values["dht"]["UNIXPATH"]) == runtime / "dht.sock"):
            return runtime
    except (configparser.Error, KeyError, UnicodeDecodeError):
        pass
    raise ValueError("DHT SQLite configuration does not select the reported cache mode and socket")


def require_dht_sqlite_result(directory, case, row, checks, participants):
    direction, mode = DHT_SQLITE_CASES[case]
    if (row.get("direction"), row.get("cache")) != (direction, mode):
        raise ValueError("DHT SQLite case direction or mode disagrees with the result")
    config = row.get("configuration")
    runtime = configuration(directory, config, mode)
    block = row.get("test_block")
    key, data = (block.get("key"), block.get("data")) if isinstance(block, dict) else (None, None)
    if (not isinstance(key, str) or TEST_KEY.fullmatch(key) is None
            or not isinstance(data, str) or re.fullmatch("[a-f0-9]{32}", data) is None):
        raise ValueError("missing DHT SQLite TEST block")

    commands = row.get("commands")
    if not isinstance(commands, list) or not isinstance(participants, dict):
        raise ValueError("missing DHT SQLite commands or actors")
    by_stdout = {}
    for index, command in enumerate(commands):
        name = command.get("stdout") if isinstance(command, dict) else None
        if not isinstance(name, str) or name in by_stdout:
            raise ValueError("missing or ambiguous DHT SQLite command stdout")
        by_stdout[name] = index

    original, restarted = "dht", "dht-restarted"
    client, service = ("c", "rust") if direction == "C-to-Rust" else ("rust", "c")
    config_path = None

    def command(index, label, role, args=(), *, daemon=False):
        nonlocal config_path
        record = commands[index]
        argv = record.get("argv")
        actor = participants.get(role)
        path = actor.get("path") if isinstance(actor, dict) else None
        if (not isinstance(path, str) or not Path(path).is_absolute()
                or not isinstance(argv, list) or len(argv) < 5
                or not isinstance(argv[2], str) or not Path(argv[2]).is_absolute()
                or Path(argv[2]).name != config["path"]
                or config_path not in (None, argv[2])
                or argv != [path, "-c", argv[2], "-L", "ERROR", *args]
                or record.get("name") != label or record.get("configuration") != config
                or record.get("one_shot") is not (not daemon)
                or record.get("owned_process_group") is not True
                or record.get("diagnostic") is not False
                or type(record.get("exit_code")) is not int or record["exit_code"] != 0
                or any(field in record for field in ("launch_failure", "interrupted", "forced_kill",
                                                     "forced_cleanup", "deferred_signals"))):
            raise ValueError(f"invalid DHT SQLite command: {label}")
        if (record.get("stop_signal") != "SIGTERM" if daemon else
                record.get("timed_out") is not False or "stop_signal" in record):
            raise ValueError(f"unexpected DHT SQLite command exit: {label}")
        config_path = argv[2]
        return record

    def positions(label):
        return [i for i, record in enumerate(commands) if record.get("name") == label]

    def single_command(label, *args, **kwargs):
        matches = positions(label)
        if len(matches) != 1:
            raise ValueError(f"expected one DHT SQLite command: {label}")
        return matches[0], command(matches[0], label, *args, **kwargs)

    def observations(name):
        return [row.get("observation") for row in checks if row.get("name") == name]

    def observation(name):
        matches = observations(name)
        if len(matches) != 1 or not isinstance(matches[0], dict):
            raise ValueError(f"missing or ambiguous DHT SQLite observation: {name}")
        return matches[0]

    def stdout(record):
        return retained_bytes(directory, record["stdout"], record.get("stdout_sha256"), 16_384, PROFILE)

    def find_stdout(name, label):
        if not isinstance(name, str) or name not in by_stdout:
            raise ValueError(f"DHT SQLite observation does not name a {label} transcript")
        return by_stdout[name]

    def lookup_indices(phase, expected):
        matches = observations(phase)
        if not matches or (phase != "sqlite-cache-restart-miss" and len(matches) != 1):
            raise ValueError(f"missing or ambiguous DHT SQLite lookup: {phase}")
        indices = []
        for found in matches:
            if not isinstance(found, dict) or found.get("key") != key:
                raise ValueError(f"wrong DHT SQLite key: {phase}")
            index = find_stdout(found.get("stdout"), "GET")
            record = command(index, "get", f"{client}_client", get_arguments(key))
            if stdout(record) != expected or (indices and index <= indices[-1]):
                raise ValueError(f"wrong DHT SQLite GET transcript: {phase}")
            indices.append(index)
        return indices

    first, old = single_command(original, f"{service}_service", daemon=True)
    second, new = single_command(restarted, f"{service}_service", daemon=True)
    # The restarted listener is checked at startup and again after the miss.
    for name, daemon, count in ((original, old, 1), (restarted, new, 2)):
        pid = daemon.get("pid")
        peers = observations(name + "-owns-listener")
        if (type(pid) is not int or pid <= 0 or len(peers) != count
                or any(not isinstance(peer, dict) or peer.get("pid") != pid
                       or type(peer.get("uid")) is not int or peer["uid"] < 0 for peer in peers)):
            raise ValueError(f"DHT SQLite listener does not belong to {name}")

    same_peer = observation("sqlite-restart-same-peer")
    hello_indices = []
    for label in ("original_stdout", "restarted_stdout"):
        index = find_stdout(same_peer.get(label), "HELLO")
        match = HELLO.fullmatch(stdout(command(index, "hello", f"{client}_hello")))
        if match is None or match[1].decode("ascii") != same_peer.get("identity"):
            raise ValueError("retained DHT SQLite HELLO identities do not match")
        hello_indices.append(index)

    writes = [i for i in positions("put")
              if isinstance(commands[i].get("argv"), list) and key in commands[i]["argv"][5:]]
    if len(writes) != 2:
        raise ValueError("DHT SQLite needs two writes of the original TEST block")
    for index in writes:
        command(index, "put", f"{client}_put", put_arguments(key, data))

    monitor, watched = single_command("monitor", f"{client}_monitor", TEST_MONITOR_ARGS, daemon=True)
    line = test_get_line(0, key)
    witnessed = observation("sqlite-restart-get-observed")
    if (witnessed.get("expected") != line or witnessed.get("actual_line") not in (line, line + "\r")
            or stdout(watched).splitlines()[:1] != [line.encode("ascii")]):
        raise ValueError("DHT SQLite restart monitor did not observe the exact GET")

    empty, = lookup_indices("sqlite-cache-empty", b"")
    hit, = lookup_indices("sqlite-cache-hit", test_result(data))
    before_stop, = lookup_indices("sqlite-cache-hit-before-stop", test_result(data))
    misses = lookup_indices("sqlite-cache-restart-miss", b"")
    restarted_hit, = lookup_indices("sqlite-cache-restart-hit", test_result(data))
    if not (first < hello_indices[0] < empty < writes[0] < hit < before_stop < second
            < hello_indices[1] < monitor < misses[0] <= misses[-1] < writes[1] < restarted_hit):
        raise ValueError("DHT SQLite observations do not follow the write and restart order")

    observed = observation("sqlite-mode-observed")
    databases = observed.get("databases")
    if (observed.get("mode") != mode or observed.get("owned_pid") != old["pid"]
            or not isinstance(databases, list) or len(databases) != (mode == "temporary")):
        raise ValueError("wrong backing file observation for the DHT SQLite mode")
    if mode == "temporary":
        database, = databases
        path = database.get("path") if isinstance(database, dict) else None
        if (not isinstance(path, str) or Path(path).parent != runtime / "tmp"
                or Path(path).name in ("", "..")
                or type(database.get("device")) is not int or database["device"] < 0
                or type(database.get("inode")) is not int or database["inode"] <= 0
                or type(database.get("unlinked")) is not bool
                or observation("sqlite-temporary-retired") != (database | {"owned_pid": old["pid"]})):
            raise ValueError("DHT SQLite retirement does not match the original temporary database")
    elif observations("sqlite-temporary-retired"):
        raise ValueError("unexpected temporary database retirement in DHT SQLite memory mode")
