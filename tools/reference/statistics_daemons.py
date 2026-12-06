#!/usr/bin/env python3
"""Exercise actual official C STATISTICS programs and the Rust implementation.

Both directions use unmodified, normally linked C executables from a checked
Meson build receipt. All services bind private Unix sockets in an owned 0700
temporary directory. No ARM, peer transport, bootstrap or public network starts.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from build_reference import BUILD_ORIGINS, PUBLISHED_BUILD
from build_reference import save, sha256 as digest
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.inputs import ReferenceBuild, snapshot_program
from daemon_compare.processes import Harness, artifact, signal_owned
from linux_images import Images
from source_fingerprint import fingerprints

ROOT = Path(__file__).resolve().parents[2]
SUBSYSTEM = "rust-c-interop"
COUNTER = "counter"
TRANSIENT = "transient"


def read_dump(path):
    """Validate official persistent SET framing, independently of Rust codecs."""
    data = path.read_bytes()
    rows = []
    offset = 0
    while offset < len(data):
        header = data[offset:offset + 4]
        if len(header) != 4:
            raise ValueError("persistent file has a partial message header")
        length, kind = int.from_bytes(header[:2], "big"), int.from_bytes(header[2:], "big")
        frame = data[offset:offset + length]
        if kind != 168 or length < 18 or len(frame) != length:
            raise ValueError("persistent file is not a complete official SET stream")
        flags = int.from_bytes(frame[4:8], "big")
        names = frame[16:].split(b"\0")
        if flags != 2 or len(names) != 3 or names[-1] != b"":
            raise ValueError("persistent file has noncanonical flags or names")
        rows.append({"subsystem": names[0].hex(), "name": names[1].hex(), "value": int.from_bytes(frame[8:16], "big")})
        offset += length
    if not rows:
        raise ValueError("persistent dump is empty")
    return rows


class StatisticsHarness(Harness):
    def retain_config(self, path, socket_path, database, name):
        config(path, socket_path, database)
        self.record_configuration(path, copy_to=self.output / name)

    def watch_value(self, owned, expected):
        self.watch_line(owned, owned["row"]["name"] + "-value-" + str(expected), expected)

    def malformed(self, name, path):
        frames = {"undersized-header": b"\0\x03\0\xa9", "partial-eof": b"\0\x08\0\xa9s\0x"}
        for case, frame in frames.items():
            started = time.monotonic()
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(3)
                peer.connect(str(path))
                try:
                    peer.sendall(frame)
                    peer.shutdown(socket.SHUT_WR)
                    closed = peer.recv(1) == b""
                    observation = "eof" if closed else "unexpected-data"
                except (ConnectionResetError, BrokenPipeError):
                    closed, observation = True, "peer-reset"
            row = {"service": name, "case": case, "sent_hex": frame.hex(), "observed": observation,
                   "elapsed_seconds": round(time.monotonic() - started, 6)}
            self.probes.append(row)
            self.check(name + "-reject-" + case, closed, row)

    def unknown_type(self, name, path, expect_timeout):
        # v0.29.1 MQ_inject_message handles SYSERR but not NO. An unmatched
        # message therefore leaves needs_continue set in the C service. Record
        # this actual source discrepancy instead of inventing a C close event
        # or forcing the Rust service to retain an unusable connection.
        started = time.monotonic()
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(.2)
            peer.connect(str(path))
            try:
                peer.sendall(b"\0\x04\xff\xfe")
                peer.shutdown(socket.SHUT_WR)
                observation = "eof" if peer.recv(1) == b"" else "unexpected-data"
            except socket.timeout:
                observation = "read-timeout"
            except (ConnectionResetError, BrokenPipeError):
                observation = "peer-reset"
        row = {"service": name, "case": "unknown-type", "sent_hex": "0004fffe", "observed": observation,
               "elapsed_seconds": round(time.monotonic() - started, 6), "known_reference_variance": True}
        self.diagnostics["probes"].append(row)
        expected = {"read-timeout"} if expect_timeout else {"eof", "peer-reset"}
        self.check(name + "-unknown-type-observation", observation in expected, row, diagnostic=True)

    def reference_unknown_shutdown(self, owned):
        """Observe and clean the known C invalid-message bug in isolation.

        The forced kill is explicit diagnostic cleanup. It must never be
        confused with the normal persistent restart cases' graceful exit zero.
        """
        process = owned["process"]
        signal_owned(process, signal.SIGTERM)
        try:
            code = process.wait(timeout=.5)
            paused = False
        except subprocess.TimeoutExpired:
            paused = True
            signal_owned(process, signal.SIGKILL)
            code = process.wait(timeout=5)
        owned["row"].update(known_reference_variance=True, observed_soft_shutdown_timeout=paused,
                             intentional_diagnostic_kill=paused)
        self.close_logs(owned)
        self.check("c-unknown-type-soft-shutdown-variance-observed", paused and code == -signal.SIGKILL,
                   {"soft_shutdown_timed_out": paused, "exit_code_after_owned_cleanup": code}, diagnostic=True)


def config(path, socket_path, database):
    path.write_text(f"""[PATHS]
GNUNET_RUNTIME_DIR = {path.parent}
GNUNET_DATA_HOME = {path.parent}
GNUNET_CACHE_HOME = {path.parent}
GNUNET_CONFIG_HOME = {path.parent}
[statistics]
UNIXPATH = {socket_path}
DATABASE = {database}
HOSTNAME = localhost
PORT = 0
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
ACCEPT_FROM = 127.0.0.1;
ACCEPT_FROM6 = ::1;
DISABLE_SOCKET_FORWARDING = YES
""")


def rust_get(harness, binary, path, name, value, persistent=None):
    raw = harness.command("rust-get-" + name, [str(binary), "statistics", "get", str(path), SUBSYSTEM, name])
    rows = [json.loads(line) for line in raw.splitlines()]
    if value is None:
        harness.check("rust-empty-" + name, rows == [{"event": "statistics_end", "count": 0}] and type(rows[0].get("count")) is int, rows)
        return
    harness.check("rust-get-" + name + "-exact-end", len(rows) == 2 and rows[-1] == {"event": "statistics_end", "count": 1} and type(rows[-1].get("count")) is int, rows)
    row = rows[0]
    harness.check("rust-get-" + name + "-value", row.get("event") == "statistics_value" and type(row.get("value")) is int and row.get("value") == value and row.get("subsystem") == SUBSYSTEM and row.get("name") == name and row.get("subsystem_bytes") == list(SUBSYSTEM.encode()) and row.get("name_bytes") == list(name.encode()), row)
    if persistent is not None:
        harness.check("rust-get-" + name + "-persistent", type(row.get("persistent")) is bool and row.get("persistent") == persistent, row)


def rust_set(harness, binary, path, name, value, persistent=False, relative=False):
    argv = [str(binary), "statistics", "set", str(path), SUBSYSTEM, name, str(value)]
    if persistent:
        argv.append("--persistent")
    if relative:
        argv.append("--relative")
    raw = harness.command("rust-set-" + name, argv)
    harness.check("rust-set-" + name + "-confirmed", [json.loads(line) for line in raw.splitlines()] == [{"event": "statistics_set_confirmed"}])


def text_selector(binary, conf, name, *, quiet=False):
    argv = [str(binary), "-c", str(conf), "-L", "ERROR"]
    if quiet:
        argv.append("-q")
    return [*argv, "-s", SUBSYSTEM, "-n", name]


def c_get(harness, binary, conf, name, expected):
    raw = harness.command("c-get-" + name, text_selector(binary, conf, name, quiet=True))
    harness.check("c-get-" + name + "-value", raw.strip() == str(expected).encode(), {"actual": raw.decode(errors="replace"), "expected": expected})
    return raw


def c_set(harness, binary, conf, name, value, persistent=False):
    argv = text_selector(binary, conf, name)
    if persistent:
        argv.append("-p")
    harness.command("c-set-" + name, [*argv, str(value)])


def start_watch(harness, role, binary, conf, initial):
    argv = [*text_selector(binary, conf, COUNTER, quiet=True), "-w"]
    watcher = harness.start(role, argv, watch=True)
    harness.watch_value(watcher, initial)
    harness.capture_images(watcher, "ready_images")
    return watcher


def finish_watch(harness, watcher, expected):
    harness.finish(watcher)
    harness.check(watcher["row"]["name"] + "-exact-values",
                  watcher["out_path"].read_bytes().splitlines() == [str(value).encode() for value in expected])


def standalone_rust_roundtrip(harness, rust, reference, conf, name, value):
    raw = harness.command("rust-statistics-set-" + name, [*text_selector(rust, conf, name), "-p", str(value)])
    harness.check("rust-statistics-set-" + name + "-stdout", raw == b"", raw.decode(errors="replace"))
    actual = harness.command("rust-statistics-get-" + name, text_selector(rust, conf, name, quiet=True))
    c_output = c_get(harness, reference, conf, name, value)
    expected = f"{value:16}\n"
    harness.check("rust-statistics-get-" + name + "-text", actual == c_output == expected.encode(),
                  {"rust": actual.decode(errors="replace"), "c": c_output.decode(errors="replace"), "expected": expected})


def normal_cases(harness, active, owned, report, normal_only):
    output = harness.output
    # Rust client against the actual unmodified reference daemon.
    c_socket, c_dump, c_conf = owned / "c.sock", owned / "c.dat", owned / "c.conf"
    harness.retain_config(c_conf, c_socket, c_dump, "c-service.conf")
    c_server = harness.start("c-service-first", [str(active["c_service"]), "-c", str(c_conf), "-L", "ERROR"])
    harness.ready(c_server, c_socket)
    report["full_c_statistics_daemon"] = True
    rust_set(harness, active["rust_client"], c_socket, COUNTER, 41, persistent=True)
    rust_get(harness, active["rust_client"], c_socket, COUNTER, 41, True)
    c_get(harness, active["c_client"], c_conf, COUNTER, 41)
    if not normal_only:
        harness.malformed("c-service", c_socket)
        c_get(harness, active["c_client"], c_conf, COUNTER, 41)
    watcher = start_watch(harness, "rust-watch-c-service", active["rust_statistics"], c_conf, 41)
    standalone_rust_roundtrip(harness, active["rust_statistics"], active["c_client"], c_conf, COUNTER, 43)
    harness.watch_value(watcher, 43)
    rust_get(harness, active["rust_client"], c_socket, COUNTER, 43, True)
    c_set(harness, active["c_client"], c_conf, COUNTER, 57)
    harness.watch_value(watcher, 57)
    rust_get(harness, active["rust_client"], c_socket, COUNTER, 57, False)
    rust_set(harness, active["rust_client"], c_socket, COUNTER, 99, persistent=True)
    harness.watch_value(watcher, 99)
    rust_set(harness, active["rust_client"], c_socket, TRANSIENT, 7)
    c_get(harness, active["c_client"], c_conf, TRANSIENT, 7)
    finish_watch(harness, watcher, (41, 43, 57, 99))
    harness.finish(c_server)
    c_retained = output / "c-statistics.dat"
    shutil.copy2(c_dump, c_retained)
    c_rows = read_dump(c_retained)
    harness.check("c-dump-official-set-stream", any(row["subsystem"] == SUBSYSTEM.encode().hex() and row["name"] == COUNTER.encode().hex() and row["value"] == 99 for row in c_rows), c_rows)
    c_restart = harness.start("c-service-restart", [str(active["c_service"]), "-c", str(c_conf), "-L", "ERROR"])
    harness.ready(c_restart, c_socket)
    rust_get(harness, active["rust_client"], c_socket, COUNTER, 99, True)
    rust_get(harness, active["rust_client"], c_socket, TRANSIENT, None)
    harness.finish(c_restart)
    if not normal_only:
        # Keep the known invalid-message reference bug off the successful
        # persistent-restart instances. It cannot earn compatibility credit.
        bad_socket, bad_conf = owned / "bad-c.sock", owned / "bad-c.conf"
        config(bad_conf, bad_socket, owned / "bad-c.dat")
        bad_reference = harness.start("c-service-known-invalid-message-variance", [str(active["c_service"]), "-c", str(bad_conf), "-L", "ERROR"], diagnostic=True)
        harness.ready(bad_reference, bad_socket)
        harness.unknown_type("c-service", bad_socket, expect_timeout=True)
        harness.reference_unknown_shutdown(bad_reference)
    # Unmodified reference C client against the real Rust service host.
    r_socket, r_dump, r_conf = owned / "r.sock", owned / "r.dat", owned / "r.conf"
    harness.retain_config(r_conf, r_socket, r_dump, "rust-service.conf")
    def start_rust(generation, configuration=r_conf, socket_path=r_socket):
        command = [str(active["rust_service"]), "-c", str(configuration), "-L", "ERROR"]
        service = harness.start("rust-service-" + str(generation), command)
        harness.ready(service, socket_path, b"READY statistics persistence=official-set-snapshot\n")
        return service
    rust_server = start_rust(0)
    c_set(harness, active["c_client"], r_conf, COUNTER, 55, persistent=True)
    rust_get(harness, active["rust_client"], r_socket, COUNTER, 55, True)
    c_get(harness, active["c_client"], r_conf, COUNTER, 55)
    if not normal_only:
        harness.malformed("rust-service", r_socket)
        harness.unknown_type("rust-service", r_socket, expect_timeout=False)
        c_get(harness, active["c_client"], r_conf, COUNTER, 55)
    watcher = start_watch(harness, "c-watch-rust-service", active["c_client"], r_conf, 55)
    rust_set(harness, active["rust_client"], r_socket, COUNTER, 57, persistent=True)
    harness.watch_value(watcher, 57)
    rust_set(harness, active["rust_client"], r_socket, COUNTER, -9, persistent=True, relative=True)
    harness.watch_value(watcher, 48)
    finish_watch(harness, watcher, (55, 57, 48))
    c_get(harness, active["c_client"], r_conf, COUNTER, 48)
    c_set(harness, active["c_client"], r_conf, TRANSIENT, 7)
    rust_get(harness, active["rust_client"], r_socket, TRANSIENT, 7, False)
    harness.finish(rust_server)
    harness.check("rust-first-socket-cleanup", not r_socket.exists())
    r_retained = output / "rust-statistics.dat"
    shutil.copy2(r_dump, r_retained)
    r_rows = read_dump(r_retained)
    harness.check("rust-dump-official-set-stream", any(row["subsystem"] == SUBSYSTEM.encode().hex() and row["name"] == COUNTER.encode().hex() and row["value"] == 48 for row in r_rows), r_rows)
    report["persistent_dumps"] = [artifact(path, output) for path in (c_retained, r_retained)]
    rust_restart = start_rust(1)
    c_get(harness, active["c_client"], r_conf, COUNTER, 48)
    rust_get(harness, active["rust_client"], r_socket, COUNTER, 48, True)
    rust_get(harness, active["rust_client"], r_socket, TRANSIENT, None)
    harness.finish(rust_restart)
    harness.check("rust-restart-socket-cleanup", not r_socket.exists())
    # Load each implementation's real persistent file with the other
    # implementation; byte inspection alone would not establish this.
    cross_c_socket, cross_c_conf, cross_c_dump = owned / "xc.sock", owned / "xc.conf", owned / "xc.dat"
    shutil.copy2(r_retained, cross_c_dump)
    harness.retain_config(cross_c_conf, cross_c_socket, cross_c_dump, "c-load-rust-dump.conf")
    cross_c = harness.start("c-service-load-rust-dump", [str(active["c_service"]), "-c", str(cross_c_conf), "-L", "ERROR"])
    harness.ready(cross_c, cross_c_socket)
    c_get(harness, active["c_client"], cross_c_conf, COUNTER, 48)
    rust_get(harness, active["rust_client"], cross_c_socket, COUNTER, 48, True)
    harness.finish(cross_c)
    cross_r_socket, cross_r_conf, cross_r_dump = owned / "xr.sock", owned / "xr.conf", owned / "xr.dat"
    shutil.copy2(c_retained, cross_r_dump)
    harness.retain_config(cross_r_conf, cross_r_socket, cross_r_dump, "rust-load-c-dump.conf")
    cross_r = start_rust("load-c-dump", cross_r_conf, cross_r_socket)
    c_get(harness, active["c_client"], cross_r_conf, COUNTER, 99)
    rust_get(harness, active["rust_client"], cross_r_socket, COUNTER, 99, True)
    harness.finish(cross_r)
    harness.check("rust-cross-load-socket-cleanup", not cross_r_socket.exists())


def watch_initial(harness, active, owned, report, direction):
    value = 55
    socket_path, database, configuration = owned / "watch.sock", owned / "watch.dat", owned / "watch.conf"
    names = SUBSYSTEM.encode() + b"\0" + COUNTER.encode() + b"\0"
    # Public SET dump framing, independent of the Rust store encoder.
    frame = (16 + len(names)).to_bytes(2, "big") + b"\x00\xa8\x00\x00\x00\x02"
    fixture = harness.output / "watch-initial-input.dat"
    fixture.write_bytes(frame + value.to_bytes(8, "big") + names)
    report["persistent_dumps"] = [artifact(fixture, harness.output)]
    shutil.copy2(fixture, database)
    harness.retain_config(configuration, socket_path, database, "watch-initial.conf")

    if direction == "C-to-Rust":
        service_actor, watch_actor = "rust_service", "c_client"
        service_role, watch_role = "rust-service-watch-initial", "c-watch-initial"
        ready_line = b"READY statistics persistence=official-set-snapshot\n"
    elif direction == "Rust-to-C":
        service_actor, watch_actor = "c_service", "rust_statistics"
        service_role, watch_role = "c-service-watch-initial", "rust-watch-initial"
        ready_line = None
    else:
        raise ValueError("unsupported WATCH direction")
    common = ["-c", str(configuration), "-L", "ERROR"]
    service = harness.start(service_role, [str(active[service_actor]), *common])
    harness.ready(service, socket_path, ready_line)
    report["full_c_statistics_daemon"] = service_actor == "c_service"
    watcher = start_watch(harness, watch_role, active[watch_actor], configuration, value)
    finish_watch(harness, watcher, (value,))
    harness.finish(service)
    if service_actor == "rust_service":
        harness.check("watch-initial-socket-cleanup", not socket_path.exists())


def run_suite(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    watch_direction = getattr(args, "watch_initial", None)
    storage_direction = getattr(args, "storage_interchange", None)
    capture_requested = bool(storage_direction) or getattr(args, "capture_linux_images", False)
    narrow_profile = bool(watch_direction or storage_direction)
    report = {"schema": 1, "kind": "official-c-statistics-daemon-ipc", "status": "failed",
              "full_c_statistics_daemon": False, "full_gnunet_peer": False, "p2p_peer_interoperation": False,
              "scope": "Actual upstream STATISTICS daemon and CLI in both directions, standalone Rust CLI absolute SET and selector GET, WATCH and observed graceful persistent restart. No whole GNUnet peer, ARM activation, crash consistency or full API-inventory certification.",
              "selected_profile": "first-normal" if args.normal_only else "normal-with-protocol-diagnostics",
              "unexecuted_profiles": ["malformed/partial-EOF", "unknown-message-type"] if args.normal_only else [],
              "executed_checks": 0, "commands": [], "checks": [],
              "linux_image_capture": {"status": "incomplete" if capture_requested else "not-requested"}}
    if watch_direction:
        report.update(selected_profile="watch-initial-only", watch_direction=watch_direction,
                      scope="Initial numeric WATCH notification between the official C and Rust STATISTICS programs over private Unix IPC. Startup uses an independently encoded persistent SET fixture.",
                      unexecuted_profiles=["SET", "GET", "WATCH changes", "persistence restart", "diagnostics"])
    elif storage_direction:
        report.update(selected_profile="storage-interchange", storage_direction=storage_direction,
                      scope="A production STATISTICS daemon loads the other daemon's actual public SET dump after graceful shutdown; an independent wire probe supplies SET and GET over private Unix IPC.",
                      full_c_statistics_daemon=True,
                      unexecuted_profiles=["CLI interoperability", "WATCH", "crash durability", "diagnostics"])
    harness = None
    owned = None
    try:
        reference = ReferenceBuild.load(args.reference, "statistics", expected_origin=args.expect_origin)
        raw_receipt, receipt = reference.raw, reference.receipt
        published = receipt["kind"] == PUBLISHED_BUILD
        if published and not (args.normal_only or narrow_profile):
            raise ValueError("diagnostics use the pinned Git reference")
        before = fingerprints(ROOT, require_tracked=capture_requested)
        report["input_fingerprints"] = before
        report["upstream"] = receipt["upstream"]
        report["reference_build_kind"] = receipt["kind"]
        frozen_receipt = output / "reference-build.json"
        frozen_receipt.write_bytes(raw_receipt)
        report["reference_receipt"] = reference.receipt_identity()
        report["retained_reference_receipt"] = artifact(frozen_receipt, output)
        binaries = output / "binaries"
        binaries.mkdir()
        participants = {}
        if storage_direction:
            participants.update(c_service=reference.executables["service"],
                                rust_service=args.rust_service.resolve())
        if not storage_direction and watch_direction != "Rust-to-C":
            participants.update(c_client=reference.executables["client"],
                                rust_service=args.rust_service.resolve())
        if not storage_direction and watch_direction != "C-to-Rust":
            participants.update(c_service=reference.executables["service"],
                                rust_statistics=args.rust_statistics.resolve())
        if not narrow_profile:
            participants["rust_client"] = args.rust_client.resolve()
        report["participants"] = {name: {"original": str(path), "sha256": digest(path)} for name, path in participants.items()}
        active = {name: snapshot_program(path, binaries, name) for name, path in participants.items()}
        for name, path in active.items():
            report["participants"][name]["snapshot"] = str(path)
        # Do not let a developer's GNUNET_BASE_CONFIG, activation hints or test
        # overrides replace these private fixtures. HOME is left untouched;
        # task-specific XDG locations isolate configuration/data without
        # changing the user's actual environment or home directory.
        env = {name: value for name, value in os.environ.items()
               if not name.startswith(("GNUNET_", "LD_", "DYLD_", "LISTEN_"))}
        env.update(reference.environment, LC_ALL="C")
        images = Images(output) if capture_requested else None
        harness = StatisticsHarness(output, env, images)
        report["commands"], report["checks"] = harness.commands, harness.checks
        report["configurations"] = harness.configurations
        report["diagnostics"] = harness.diagnostics
        report["malformed_probes"] = harness.probes
        owned = Path(tempfile.mkdtemp(prefix="gn-iop-"))
        owned.chmod(0o700)
        for name, relative in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                               ("XDG_CACHE_HOME", "cache"), ("XDG_RUNTIME_DIR", "runtime")):
            directory = owned / relative
            directory.mkdir(mode=0o700)
            env[name] = str(directory)
        report["owned_runtime"] = str(owned)
        if watch_direction:
            watch_initial(harness, active, owned, report, watch_direction)
        elif storage_direction:
            from statistics_storage_probe import run

            run(harness, active, owned, report, storage_direction)
        else:
            normal_cases(harness, active, owned, report, args.normal_only)
        report["source_unchanged"] = fingerprints(ROOT, require_tracked=capture_requested) == before
        report["reference_unchanged"] = reference.source_unchanged()
        report["reference_receipt_unchanged"] = reference.receipt_unchanged() and frozen_receipt.read_bytes() == raw_receipt
        report["reference_runtime_inputs_unchanged"] = reference.artifacts_unchanged()
        report["configurations_unchanged"] = harness.configurations_unchanged()
        report["participants_unchanged"] = all(digest(path) == report["participants"][name]["sha256"] == digest(active[name]) for name, path in participants.items())
        report["persistent_dumps_unchanged"] = all(
            digest(output / ref["path"]) == ref["sha256"] for ref in report["persistent_dumps"]
        )
        report["reference_diagnostics"] = [{"name": row["name"], "stderr": row["stderr"], "bytes": (output / row["stderr"]).stat().st_size, "stderr_sha256": row["stderr_sha256"]}
                                           for row in harness.commands + harness.diagnostics["commands"] if row["name"].startswith("c-") and (output / row["stderr"]).stat().st_size]
        report["known_variances"] = [] if storage_direction else ["Pinned C WATCH client interprets persistence using the VALUE UID high bit, while the actual C and Rust servers emit flags bit 2. Numeric watch values are checked; this report does not erase that upstream flag interpretation discrepancy."]
        if not args.normal_only and not narrow_profile:
            report["known_variances"].append("Pinned C MQ_inject_message does not handle NO for an unmatched type, leaving that invalid-message connection paused and preventing soft shutdown. A separate C diagnostic instance observes the read/soft-shutdown timeout and is explicitly killed and reaped. Normal persistent C instances must exit zero. Rust closes unsupported requests. This is not identical invalid-message behavior or whole-service compatibility credit.")
        harness.check("all-proof-inputs-unchanged", all(report[key] for key in (
            "source_unchanged", "reference_unchanged", "reference_receipt_unchanged",
            "reference_runtime_inputs_unchanged", "configurations_unchanged",
            "participants_unchanged", "persistent_dumps_unchanged",
        )))
        report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        cleanup_errors = []
        if harness is not None:
            try:
                harness.cleanup()
            except BaseException as error:
                cleanup_errors.append({"phase": "harness-cleanup", "error": type(error).__name__ + ": " + str(error)})
            cleanup_errors.extend(harness.cleanup_errors)
            report["executed_checks"] = len(harness.checks)
            report["diagnostic_observations"] = len(harness.diagnostics["checks"])
            report["owned_processes_reaped"] = True
            for child in harness.services:
                try:
                    if child["process"] is not None and child["process"].poll() is None:
                        report["owned_processes_reaped"] = False
                        cleanup_errors.append({"name": child["row"]["name"], "phase": "final-reap-observation", "error": "owned child remains live"})
                except BaseException as error:
                    report["owned_processes_reaped"] = False
                    cleanup_errors.append({"name": child["row"]["name"], "phase": "final-reap-observation", "error": type(error).__name__ + ": " + str(error)})
        if owned is not None:
            try:
                shutil.rmtree(owned)
                report["owned_runtime_removed"] = not owned.exists()
            except BaseException as error:
                report["owned_runtime_removed"] = False
                cleanup_errors.append({"phase": "runtime-directory", "error": type(error).__name__ + ": " + str(error)})
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "failed"
        if harness is not None:
            report["linux_image_capture"] = harness.image_coverage(report["participants"], report["status"] == "passed")
            if (storage_direction and report["status"] == "passed"
                    and report["linux_image_capture"]["status"] != "matched-long-lived-actors"):
                report.update(status="failed", failure="missing complete live images for the storage exchange")
        try:
            save(output / "result.json", report)
        except BaseException as error:
            report["status"] = "failed"
            report["report_failure"] = type(error).__name__ + ": " + str(error)
    print(json.dumps({"status": report["status"], "executed_checks": report["executed_checks"], "report": str(output / "result.json"), "failure": report.get("failure"), "cleanup_errors": report.get("cleanup_errors", []), "report_failure": report.get("report_failure")}))
    return 0 if report["status"] == "passed" else 1


def main():
    def interrupted(signum, _frame):
        raise InterruptedError("harness interrupted by signal " + str(signum))
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path, help="build_reference.py build-result.json")
    parser.add_argument("--expect-origin", choices=BUILD_ORIGINS, help="require this kind of reference build")
    parser.add_argument("--rust-client", type=Path, help="Rust gnunet-cli binary for the full suite")
    parser.add_argument("--rust-statistics", type=Path, help="standalone Rust gnunet-statistics binary")
    parser.add_argument("--rust-service", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--normal-only", action="store_true", help="Select normal Unix GET/SET, C WATCH and graceful persistence restart; exclude protocol-error probes")
    profiles.add_argument("--watch-initial", choices=DIRECTIONS, help="Observe the initial WATCH value with the selected client-to-service direction")
    profiles.add_argument("--storage-interchange", choices=DIRECTIONS,
                          help="Exchange the actual production daemon database in this writer-to-reader direction on Linux")
    parser.add_argument("--capture-linux-images", action="store_true", help="Retain executable file mappings of ready actors through graceful shutdown")
    args = parser.parse_args()
    if args.watch_initial != "Rust-to-C" and args.rust_service is None:
        parser.error("this profile requires --rust-service")
    if not args.storage_interchange and args.watch_initial != "C-to-Rust" and args.rust_statistics is None:
        parser.error("this profile requires --rust-statistics")
    if not (args.watch_initial or args.storage_interchange) and args.rust_client is None:
        parser.error("the daemon suite requires --rust-client")
    if args.storage_interchange and sys.platform != "linux":
        parser.error("--storage-interchange requires Linux /proc and SO_PEERCRED")
    if args.capture_linux_images and sys.platform != "linux":
        parser.error("--capture-linux-images requires Linux /proc")
    return run_suite(args)


if __name__ == "__main__":
    raise SystemExit(main())
