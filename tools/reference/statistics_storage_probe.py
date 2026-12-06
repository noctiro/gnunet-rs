"""Capture public SET database interchange between the two production daemons."""

import os
import socket
import struct
import time


# GNUnet's protocol registry and statistics.h define these network-order frames.
SET, GET, VALUE, END, DISCONNECT, CONFIRM = 168, 169, 170, 171, 174, 175
PERSISTENT = 2
PERSISTENCE_UID = 1 << 31
SUBSYSTEM = b"storage-interop"
COUNTER = (b"persistent", 0x0102030405060708)
TRANSIENT = (b"transient", 99)
TIMEOUT = 5
MAX_OBSERVATION_BYTES = 1024
PEER_CREDENTIALS = struct.Struct("=iII")


def frame(kind, body=b""):
    return struct.pack("!HH", len(body) + 4, kind) + body


def names(counter):
    return SUBSYSTEM + b"\0" + counter[0] + b"\0"


def update(counter, flags):
    return frame(SET, struct.pack("!IQ", flags, counter[1]) + names(counter))


def exchange(path, expected_pid, steps, transcript, *, timeout=TIMEOUT):
    """Retain actual bytes from the owned daemon within one socket deadline."""
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX) as peer:
        def check_deadline():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("STATISTICS probe deadline elapsed")
            peer.settimeout(remaining)

        def exact(size):
            data = bytearray()
            while len(data) < size:
                check_deadline()
                part = peer.recv(size - len(data))
                if not part:
                    raise ValueError("STATISTICS closed before the response was complete")
                data.extend(part)
            return bytes(data)

        check_deadline()
        peer.connect(str(path))
        pid, uid, _ = PEER_CREDENTIALS.unpack(
            peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size))
        transcript["peer"] = {"pid": pid, "uid": uid}
        if pid != expected_pid or uid != os.geteuid():
            raise ValueError("STATISTICS socket peer is not the owned daemon")
        for sent, expected in steps:
            check_deadline()
            peer.sendall(sent)
            row = {"sent": sent.hex(), "received": []}
            transcript["exchanges"].append(row)
            for check in expected:
                header = exact(4)
                length, _ = struct.unpack("!HH", header)
                if not 4 <= length <= MAX_OBSERVATION_BYTES:
                    raise ValueError("unexpected STATISTICS response size")
                received = header + exact(length - 4)
                row["received"].append(received.hex())
                if not check(received):
                    raise ValueError("unexpected STATISTICS wire reply on " + str(path))


def header_only(kind):
    return lambda data: data == frame(kind)


def value(counter, persistent):
    def matches(data):
        if len(data) < 16:
            return False
        size, kind, uid, number = struct.unpack("!HHIQ", data[:16])
        return (size == len(data) and kind == VALUE and number == counter[1]
                and bool(uid & PERSISTENCE_UID) == persistent and data[16:] == names(counter))

    return matches


def read_dump(path, size):
    with path.open("rb") as source:
        return source.read(size + 1)


def run(harness, active, runtime, report, direction):
    actors = {"C-to-Rust": ("c", "rust"), "Rust-to-C": ("rust", "c")}[direction]
    storage = {"wire": {}, "database_before_start": {}, "uid": os.geteuid()}
    report["storage"] = storage
    retained = report["persistent_dumps"] = []
    expected_dump = update(COUNTER, PERSISTENT)

    def run_actor(phase, actor, configuration, path, steps):
        daemon = harness.start(f"{actor}-service-statistics",
                               [str(active[actor + "_service"]), "-c", str(configuration), "-L", "ERROR"])
        ready_line = b"READY statistics persistence=official-set-snapshot\n" if actor == "rust" else None
        harness.ready(daemon, path, ready_line)
        transcript = {"socket": str(path), "exchanges": []}
        storage["wire"][phase] = transcript
        exchange(path, daemon["process"].pid, steps, transcript)
        harness.finish(daemon)
        harness.check(phase + "-requested-shutdown", daemon["row"].get("stop_signal") == "SIGTERM")

    def queries(has_transient):
        end = header_only(END)
        return (
            (frame(GET, names(COUNTER)), [value(COUNTER, True), end]),
            (frame(GET, names(TRANSIENT)), [value(TRANSIENT, False), end] if has_transient else [end]),
            (frame(DISCONNECT), [header_only(CONFIRM)]),
        )

    writer_socket, writer_db, writer_config = (runtime / f"writer.{suffix}" for suffix in ("sock", "dat", "conf"))
    harness.retain_config(writer_config, writer_socket, writer_db, "writer.conf")
    harness.check("writer-database-absent-before-start", not os.path.lexists(writer_db))
    storage["database_before_start"]["writer"] = {"path": str(writer_db), "state": "absent"}
    run_actor("writer", actors[0], writer_config, writer_socket, (
        (expected_dump + update(TRANSIENT, 0), ()),
        *queries(has_transient=True),
    ))

    actual = read_dump(writer_db, len(expected_dump))
    harness.check("writer-dump-contains-only-the-persistent-value", actual == expected_dump)
    retained.append(harness.retain_bytes("written.dat", actual))

    reader_socket, reader_db, reader_config = (runtime / f"reader.{suffix}" for suffix in ("sock", "dat", "conf"))
    harness.retain_config(reader_config, reader_socket, reader_db, "reader.conf")
    with reader_db.open("xb") as destination:
        destination.write(actual)
    reader_bytes = read_dump(reader_db, len(expected_dump))
    harness.check("reader-input-matches-writer-dump", reader_bytes == actual)
    imported = harness.retain_bytes("imported.dat", reader_bytes)
    retained.append(imported)
    storage["database_before_start"]["reader"] = {"path": str(reader_db), "artifact": imported}
    run_actor("reader", actors[1], reader_config, reader_socket, queries(has_transient=False))
