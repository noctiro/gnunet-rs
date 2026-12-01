#!/usr/bin/env python3
"""Check a frozen, graceful STATISTICS database exchange between native daemons."""

from __future__ import annotations

import argparse
import configparser
from dataclasses import dataclass
import json
from pathlib import Path
import struct

import statistics_watch_initial as provenance


ADAPTER = "statistics-persistence-linux"
PROFILE = "statistics-private-unix-persistence"
OPERATION = "statistics.graceful-persistence-exchange"
RUN_KIND = "official-c-statistics-daemon-ipc"
RUN_PROFILE = "storage-interchange"
C_ROLE, RUST_ROLE = "c-service-statistics", "rust-service-statistics"
ACTORS = {C_ROLE: "c_service", RUST_ROLE: "rust_service"}
DIRECTIONS = {"C-to-Rust": (C_ROLE, RUST_ROLE), "Rust-to-C": (RUST_ROLE, C_ROLE)}
READY = b"READY statistics persistence=official-set-snapshot"
CAPTURE_INPUTS = frozenset({"tools/external-contracts/statistics_persistence.py",
                            "tools/external-contracts/statistics_persistence_receipt.py",
                            "tools/reference/statistics_storage_probe.py"})

SET, GET, VALUE, END, DISCONNECT, CONFIRM = 168, 169, 170, 171, 174, 175
PERSISTENCE_UID_BIT = 1 << 31


class ServiceBuild:
    c_artifact = "service"
    rust_actor = "rust_service"
    package = program = "gnunet-service-statistics"
    source = "src/main.rs"
    feature = None


def case(direction):
    return OPERATION + ":case:" + {"C-to-Rust": "1", "Rust-to-C": "2"}[direction]


def build_sources(inputs):
    # The service build is identical to the forward WATCH service build. Only
    # the new capture and verifier inputs are outside its reviewed build scope.
    provenance.require(CAPTURE_INPUTS <= inputs.keys(), "persistence capture inputs are not bound")
    return {key: value for key, value in inputs.items() if key not in CAPTURE_INPUTS}


def frame(kind, body=b""):
    return struct.pack("!HH", 4 + len(body), kind) + body


@dataclass(frozen=True)
class Counter:
    name: bytes
    value: int
    persistent: bool

    @property
    def selector(self):
        return b"storage-interop\0" + self.name + b"\0"

    def set_frame(self):
        return frame(SET, struct.pack("!IQ", 2 if self.persistent else 0, self.value) + self.selector)

    def check_value(self, reply):
        expected_size = 16 + len(self.selector)
        provenance.require(len(reply) == expected_size and reply[:4] == struct.pack("!HH", expected_size, VALUE)
                           and reply[16:] == self.selector, "invalid STATISTICS VALUE layout or selector")
        uid, value = struct.unpack_from("!IQ", reply, 4)
        provenance.require(value == self.value and bool(uid & PERSISTENCE_UID_BIT) == self.persistent,
                           "wrong STATISTICS value or persistence marker")


PERSISTENT = Counter(b"persistent", 0x0102030405060708, True)
TRANSIENT = Counter(b"transient", 99, False)


@dataclass(frozen=True)
class Exchange:
    request: bytes
    replies: tuple[bytes | Counter, ...] = ()

    def check(self, sent, received):
        provenance.require(sent == self.request and len(received) == len(self.replies),
                           "wrong STATISTICS request or reply count")
        for expected, actual in zip(self.replies, received):
            if isinstance(expected, Counter):
                expected.check_value(actual)
            else:
                provenance.require(actual == expected, "wrong STATISTICS END or CONFIRM frame")


def lookup(counter, present):
    return Exchange(frame(GET, counter.selector), ((counter,) if present else ()) + (frame(END),))


GOODBYE = Exchange(frame(DISCONNECT), (frame(CONFIRM),))
WRITER = (Exchange(PERSISTENT.set_frame() + TRANSIENT.set_frame()),
          lookup(PERSISTENT, True), lookup(TRANSIENT, True),
          GOODBYE)
READER = (lookup(PERSISTENT, True), lookup(TRANSIENT, False), GOODBYE)


def check_config(raw, runtime, phase):
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(raw.decode("utf-8"))
    require = provenance.require
    require(set(config.sections()) == {"PATHS", "statistics"} and not config.defaults()
            and dict(config["PATHS"]) == dict.fromkeys(
                ("gnunet_runtime_dir", "gnunet_data_home", "gnunet_cache_home", "gnunet_config_home"), str(runtime))
            and dict(config["statistics"]) == {
                "unixpath": str(runtime / f"{phase}.sock"), "database": str(runtime / f"{phase}.dat"),
                "hostname": "localhost", "port": "0", "unix_match_uid": "YES", "unix_match_gid": "NO",
                "start_on_demand": "NO", "accept_from": "127.0.0.1;", "accept_from6": "::1;",
                "disable_socket_forwarding": "YES",
            }, "configuration is outside the private STATISTICS persistence profile")


def check_transcript(report, pid, uid, path, plan):
    require = provenance.require
    peer = report["peer"]
    require(set(report) == {"peer", "socket", "exchanges"} and set(peer) == {"pid", "uid"}
            and type(peer["pid"]) is int and type(peer["uid"]) is int
            and peer == {"pid": pid, "uid": uid} and report["socket"] == str(path),
            "wire transcript does not identify the configured daemon")
    exchanges = report["exchanges"]
    require(isinstance(exchanges, list) and len(exchanges) == len(plan), "wrong STATISTICS transcript length")
    for expected, exchange in zip(plan, exchanges):
        require(isinstance(exchange, dict) and set(exchange) == {"sent", "received"}
                and isinstance(exchange["received"], list), "invalid STATISTICS exchange")
        expected.check(bytes.fromhex(exchange["sent"]), [bytes.fromhex(item) for item in exchange["received"]])


def verify(root, receipt):
    require = provenance.require
    direction = receipt["direction"]
    require(direction in DIRECTIONS and (receipt["requirement"], receipt["profile"], receipt["adapter"])
            == (case(direction), PROFILE, ADAPTER)
            and receipt["build"]["profile"] == PROFILE, "wrong persistence case or direction")
    artifacts = provenance.Artifacts(root, receipt)
    run = provenance.decode(artifacts.read(receipt["observation"]))
    require(type(run["schema"]) is int and run["schema"] == 1 and run["kind"] == RUN_KIND
            and run["selected_profile"] == RUN_PROFILE and run["status"] == "passed"
            and run["storage_direction"] == direction and run["full_c_statistics_daemon"] is True
            and run["cleanup_errors"] == [] and run["diagnostics"]["commands"] == []
            and run["owned_processes_reaped"] is True and run["owned_runtime_removed"] is True,
            "wrong or unclean STATISTICS persistence run")
    inputs = receipt["implementation_inputs"]
    fingerprints = run["input_fingerprints"]
    files = fingerprints["source_files"] + fingerprints["spec_files"]
    captured = {row["path"]: row["sha256"] for row in files}
    require(len(captured) == len(files) and all(captured.get(path) == digest for path, digest in inputs.items())
            and all(run.get(key) is True for key in (
        "source_unchanged", "reference_unchanged", "reference_receipt_unchanged",
        "reference_runtime_inputs_unchanged", "configurations_unchanged", "participants_unchanged", "persistent_dumps_unchanged",
    )), "persistence run inputs changed or were not bound")

    commands, processes, participants = run["commands"], receipt["processes"], run["participants"]
    roles = DIRECTIONS[direction]
    require(tuple(row["name"] for row in commands) == roles and set(participants) == set(ACTORS.values())
            and len(processes) == 2 and {row["role"] for row in processes} == set(roles)
            and all(type(row["pid"]) is int and row["pid"] > 0 for row in commands)
            and commands[0]["pid"] != commands[1]["pid"], "wrong persistence daemon order or identity")
    by_role = {row["role"]: row for row in processes}
    require(run["linux_image_capture"] == {"status": "matched-long-lived-actors",
            "matched_long_lived": [row["stdout"] for row in commands],
            "unobserved_one_shot": [], "excluded_diagnostic": [], "failures": []},
            "missing live persistence daemon images")
    c = provenance.check_build(artifacts, {**receipt, "implementation_inputs": build_sources(inputs)},
                               run, participants, ServiceBuild)
    official = {row["sha256"] for row in c["libraries"] if Path(row["path"]).name.startswith("libgnunetutil.")}

    runtime = Path(run["owned_runtime"])
    require(runtime.is_absolute() and ".." not in runtime.parts and str(runtime) == run["owned_runtime"],
            "invalid private runtime path")
    storage = run["storage"]
    phases = ("writer", "reader")
    require(set(run["configurations"]) == {str(runtime / f"{phase}.conf") for phase in phases}
            and set(storage["wire"]) == set(storage["database_before_start"]) == set(phases)
            and type(storage["uid"]) is int and storage["uid"] >= 0,
            "wrong configuration or transcript set")
    for phase, row, plan in zip(phases, commands, (WRITER, READER)):
        role = row["name"]
        config_name = str(runtime / f"{phase}.conf")
        configuration = run["configurations"][config_name]
        require(row["argv"][1:] == ["-c", config_name, "-L", "ERROR"] and row["configuration"] == configuration
                and not row.get("inherited_fds") and row["stop_signal"] == "SIGTERM",
                "daemon did not use its private configuration or receive a graceful stop")
        check_config(artifacts.observed(configuration), runtime, phase)
        (stdout, _), maps = provenance.check_actor(artifacts, row, by_role[role], participants[ACTORS[role]])
        if role == RUST_ROLE:
            require(READY in stdout.splitlines(), "missing Rust persistence daemon readiness")
        else:
            require(any(Path(item["mapped_path"]).name.startswith("libgnunetutil.")
                        and item["artifact"]["sha256"] in official for item in maps[1:]),
                    "official C utility library not mapped by the daemon")
        check_transcript(storage["wire"][phase], row["pid"], storage["uid"], runtime / f"{phase}.sock", plan)

    before = storage["database_before_start"]
    writer_dump, reader_input = run["persistent_dumps"]
    require(before["writer"] == {"path": str(runtime / "writer.dat"), "state": "absent"}
            and before["reader"] == {"path": str(runtime / "reader.dat"), "artifact": reader_input}
            and writer_dump["path"] != reader_input["path"]
            and artifacts.observed(writer_dump) == artifacts.observed(reader_input) == PERSISTENT.set_frame(),
            "reader database is not the writer's graceful-shutdown SET dump")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    raw = provenance.bounded(args.receipt)
    verify(args.evidence_root, provenance.decode(raw))
    print(json.dumps({"receipt_sha256": provenance.sha(raw), "semantic_verdict": "pass"}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, configparser.Error) as error:
        raise SystemExit(f"STATISTICS persistence evidence rejected: {error}")
