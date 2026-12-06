"""Exercise the DHT SQLite campaign reader with retained-file fixtures."""

import hashlib
from pathlib import Path
import tempfile
import unittest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dht_sqlite_result import require_dht_sqlite_result
from reference.daemon_compare.dht_contract import (
    DHT_SQLITE_CASES, DHT_SQLITE_CHECKS, get_arguments, put_arguments, test_get_line, test_result,
)


def sqlite_fixtures(output, cases):
    participants = {f"{actor}_{role}": {"path": f"/private/actors/{actor}/{role}"}
                    for actor in ("c", "rust") for role in ("client", "hello", "monitor", "put", "service")}
    for case, (direction, mode) in DHT_SQLITE_CASES.items():
        directory = output / case
        directory.mkdir(parents=True)
        runtime = Path("/tmp/private-dht")
        key, data = "A" * 102 + "0", "17" * 16
        identity = "B" * 51 + "0"
        hello = f"gnunet://hello/{identity}/{'C' * 102}0/123456\n".encode("ascii")
        line = test_get_line(0, key)
        client, service = ("c", "rust") if direction == "C-to-Rust" else ("rust", "c")
        config_path = directory / "dht.conf"
        config = (f"[PATHS]\nGNUNET_USER_RUNTIME_DIR={runtime}\n"
                  f"[dht]\nUNIXPATH={runtime}/dht.sock\n"
                  "[dhtcache]\nDATABASE=sqlite\n[datacache-sqlite]\n"
                  f"IN_MEMORY={'YES' if mode == 'memory' else 'NO'}\n").encode("ascii")
        config_path.write_bytes(config)
        ref = {"path": config_path.name, "sha256": hashlib.sha256(config).hexdigest()}
        checks = {name: {"name": name, "passed": True} for name in DHT_SQLITE_CHECKS[case]}
        commands = []

        def command(name, role, args=(), raw=b"", *, daemon=False):
            pid = 200 + len(commands)
            stdout = f"{pid}-{name}.stdout"
            path = participants[role]["path"]
            (directory / stdout).write_bytes(raw)
            record = {"name": name, "configuration": ref, "stdout": stdout, "pid": pid,
                      "argv": [path, "-c", str(config_path), "-L", "ERROR", *args],
                      "one_shot": not daemon, "owned_process_group": True, "diagnostic": False,
                      "exit_code": 0, "stdout_sha256": hashlib.sha256(raw).hexdigest()}
            if daemon:
                record["stop_signal"] = "SIGTERM"
            else:
                record["timed_out"] = False
            commands.append(record)
            return record

        def lookup(name, contents):
            get = command("get", f"{client}_client", get_arguments(key), contents)
            checks[name]["observation"] = {"key": key, "stdout": get["stdout"]}

        old = command("dht", f"{service}_service", daemon=True)
        original = command("hello", f"{client}_hello", raw=hello)
        lookup("sqlite-cache-empty", b"")
        command("put", f"{client}_put", put_arguments(key, data))
        lookup("sqlite-cache-hit", test_result(data))
        lookup("sqlite-cache-hit-before-stop", test_result(data))
        new = command("dht-restarted", f"{service}_service", daemon=True)
        restarted = command("hello", f"{client}_hello", raw=hello)
        command("monitor", f"{client}_monitor", ["-t", "8", "-T", "30 s"],
                (line + "\r\n").encode("ascii"), daemon=True)
        lookup("sqlite-cache-restart-miss", b"")
        command("put", f"{client}_put", put_arguments(key, data))
        lookup("sqlite-cache-restart-hit", test_result(data))
        for daemon in (old, new):
            checks[daemon["name"] + "-owns-listener"]["observation"] = {"pid": daemon["pid"], "uid": 1000}
        database = {"path": str(runtime / "tmp" / "sqlite.db"), "device": 15, "inode": 7, "unlinked": True}
        checks["sqlite-mode-observed"]["observation"] = {
            "mode": mode, "owned_pid": old["pid"], "databases": [database] if mode == "temporary" else [],
        }
        if mode == "temporary":
            checks["sqlite-temporary-retired"]["observation"] = database | {"owned_pid": old["pid"]}
        checks["sqlite-restart-get-observed"]["observation"] = {"actual_line": line + "\r", "expected": line}
        checks["sqlite-restart-same-peer"]["observation"] = {
            "identity": identity, "original_stdout": original["stdout"], "restarted_stdout": restarted["stdout"],
        }
        names = list(checks.values())
        names.append(checks["dht-restarted-owns-listener"].copy())
        cases[case].update(direction=direction, cache=mode, configuration=ref, commands=commands,
                           test_block={"key": key, "data": data}, checks=names)
    return participants


class DhtSqliteEvidenceTests(unittest.TestCase):
    def test_retains_actual_order_and_contents_from_each_direction_and_mode(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            cases = {case: {} for case in DHT_SQLITE_CASES}
            participants = sqlite_fixtures(directory, cases)
            for case, row in cases.items():
                with self.subTest(case=case):
                    require_dht_sqlite_result(directory / case, case, row, row["checks"], participants)

    def test_memory_rejects_backing_file_and_retirement(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            cases = {case: {} for case in DHT_SQLITE_CASES}
            participants = sqlite_fixtures(directory, cases)
            case = "C-to-Rust-sqlite-memory"
            row = cases[case]
            mode = next(check for check in row["checks"] if check["name"] == "sqlite-mode-observed")
            retired = next(check for check in cases["C-to-Rust-sqlite-temporary"]["checks"]
                           if check["name"] == "sqlite-temporary-retired")
            mode["observation"]["databases"].append(retired["observation"])
            with self.assertRaisesRegex(ValueError, "wrong backing file"):
                require_dht_sqlite_result(directory / case, case, row, row["checks"], participants)
            mode["observation"]["databases"].clear()
            with self.assertRaisesRegex(ValueError, "unexpected temporary database retirement"):
                require_dht_sqlite_result(directory / case, case, row, [*row["checks"], retired], participants)

    def test_rejects_green_checks_with_mismatched_artifacts(self):
        mutations = {
            "wrong value": ("match", "GET transcript", "get"),
            "wrong monitor": ("match", "monitor did not observe", "monitor"),
            "missing actor": ("actor", "invalid DHT SQLite command", "dht"),
            "swapped phases": ("swap", "write and restart order", "put"),
            "wrong retired database": ("retired", "retirement does not match", "dht"),
        }
        for test, (change, error, label) in mutations.items():
            with self.subTest(test=test), tempfile.TemporaryDirectory() as work:
                directory = Path(work)
                cases = {case: {} for case in DHT_SQLITE_CASES}
                participants = sqlite_fixtures(directory, cases)
                case = "C-to-Rust-sqlite-temporary"
                row = cases[case]
                commands = row["commands"]
                command = next(row for row in commands if row["name"] == label)
                if change == "match":
                    raw = b"Different output\n"
                    (directory / case / command["stdout"]).write_bytes(raw)
                    command["stdout_sha256"] = hashlib.sha256(raw).hexdigest()
                elif change == "actor":
                    command["argv"][0] = "/private/other-daemon"
                elif change == "swap":
                    commands.remove(command)
                    commands.append(command)
                else:
                    retired = next(check for check in row["checks"] if check["name"] == "sqlite-temporary-retired")
                    retired["observation"]["inode"] += 1
                with self.assertRaisesRegex(ValueError, error):
                    require_dht_sqlite_result(directory / case, case, row, row["checks"], participants)
