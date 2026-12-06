"""The exact PEERSTORE SQLite comparison retained for release review."""

from pathlib import Path

PROFILE = "peerstore"
RUNTIME_PREFIX = "gn-peerstore-"
CONFIG = "peerstore.conf"
SOCKET = "peerstore.sock"
DATABASE = "peerstore.db"
RUST_READY = b"READY peerstore backend=sqlite persistence=sqlite workers=1\n"
SERVICES = ("peerstore", "peerstore-restarted")
STORE, READ, MONITOR = (b"STORE result=1\n", b"READ records=1 matched=yes end=yes\n",
                        b"MONITOR initial=1 sync=yes store=1 live=1 closed=yes\n")
CLIENTS = {
    "store-first": (("store", "first"), STORE),
    "read-first": (("read", "first"), READ),
    "monitor-replacement": (("monitor",), MONITOR),
    "read-replacement": (("read", "replacement"), READ),
    "read-after-restart": (("read", "replacement"), READ),
}
ACTORS = (SERVICES[0], *tuple(CLIENTS)[:-1], SERVICES[1], "read-after-restart")
DIRECTIONS = {"C-to-Rust": ("c_client", "rust_service"), "Rust-to-C": ("rust_client", "c_service")}
CHECKPOINTS = ("ready_images", "pre_stop_images")
RUST_TARGETS = {
    "rust_client": ("example", "peerstore-client", "adapters/peerstore-client-std/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-peerstore", "apps/gnunet-service-peerstore/Cargo.toml"),
}


def database_file(runtime: Path, direction: str):
    return runtime / DIRECTIONS[direction][1].split("_", 1)[0] / DATABASE


def image_coverage(direction):
    return {"status": "matched", "matched": dict.fromkeys(SERVICES, DIRECTIONS[direction][1]),
            "unobserved_one_shot": list(CLIENTS)}


def configuration(runtime, storage):
    return f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_USER_RUNTIME_DIR = {runtime}

[peerstore]
UNIXPATH = {runtime / SOCKET}
PORT = 0
HOSTNAME = localhost
BINDTO = 127.0.0.1
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
USE_INCLUDED_HELLOS = NO
DATABASE = sqlite

[peerstore-sqlite]
FILENAME = {storage}
"""


def expected_checks(direction):
    checks = {"storage-starts-empty", "configured-storage-is-sqlite",
              "configuration-before-restart-unchanged", "restarted-original-sqlite-database",
              "configuration-unchanged", "owned-runtime-removed"}
    for service in SERVICES:
        checks.update(service + "-" + suffix for suffix in
                      ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed"))
        if DIRECTIONS[direction][1] == "rust_service":
            checks.add(service + "-initialized-stdout")
    for client in CLIENTS:
        checks.update(client + "-" + suffix for suffix in ("exit", "exact-result", "original-service-alive"))
    return checks
