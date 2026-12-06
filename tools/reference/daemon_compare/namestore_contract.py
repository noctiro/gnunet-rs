"""The private NAMESTORE SQLite record lifecycle shared by capture and review."""

from __future__ import annotations

from typing import NamedTuple


PROFILE = "namestore"
CONFIG = "namestore.conf"
RUNTIME_PREFIX = "gn-namestore-"
SQLITE_PLUGIN = "libgnunet_plugin_namestore_sqlite.so"
CHECKPOINTS = ("ready_images", "pre_stop_images")
ZONE = "comparison"
RECORDS = {"first": "192.0.2.51", "second": "192.0.2.52"}
EXPIRATION = "1 h"
EXPIRATION_US = 3_600_000_000
EPOCHS = (("identity", "namestore"), ("identity-restarted", "namestore-restarted"))
DIRECTIONS = {"C-to-Rust": ("c", "rust"), "Rust-to-C": ("rust", "c")}
RUST_TARGETS = {
    "rust_client": ("bin", "gnunet-namestore", "apps/gnunet-cli/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-namestore", "apps/gnunet-service-namestore/Cargo.toml"),
    "rust_identity_cli": ("bin", "gnunet-identity", "apps/gnunet-cli/Cargo.toml"),
    "rust_identity_service": ("bin", "gnunet-service-identity", "apps/gnunet-service-identity/Cargo.toml"),
}
RUST_CLI_FEATURES = {"rust_client": "namestore", "rust_identity_cli": "identity"}


class ClientCommand(NamedTuple):
    name: str
    arguments: tuple[str, ...]
    records: tuple[str, ...] | None = None


ZONE_CREATE = ClientCommand("create-zone", ("-C", ZONE))
LIST = ("-D", "-r")
CLIENTS = (
    ClientCommand("list-empty", LIST, ()),
    *(ClientCommand("store-" + label, ("-a", "-n", label, "-t", "A", "-V", address,
                                     "-e", EXPIRATION))
      for label, address in RECORDS.items()),
    ClientCommand("list-stored", LIST, tuple(RECORDS)),
    ClientCommand("delete-first", ("-d", "-n", "first")),
    ClientCommand("list-after-delete", LIST, ("second",)),
    ClientCommand("list-after-restart", LIST, ("second",)),
)
ACTORS = (*EPOCHS[0], ZONE_CREATE.name, *(command.name for command in CLIENTS[:-1]),
          *EPOCHS[1], CLIENTS[-1].name)


def service_roles(direction):
    caller, server = DIRECTIONS[direction]
    return {name: role for identity, namestore in EPOCHS
            for name, role in ((identity, caller + "_identity_service"), (namestore, server + "_service"))}


def image_coverage(direction):
    return {"status": "matched", "matched": service_roles(direction),
            "unobserved_one_shot": [command.name for command in (ZONE_CREATE, *CLIENTS)]}


def database_file(runtime):
    return runtime / "namestore" / "records.db"


def socket_file(runtime, daemon):
    return runtime / (daemon.removesuffix("-restarted") + ".sock")


def configuration(runtime):
    settings = {
        "PATHS": {"GNUNET_HOME": runtime, "GNUNET_USER_RUNTIME_DIR": runtime},
        "identity": {"EGODIR": runtime / "c-egos", "SUBSYSTEM_CFG": runtime / "c-identity.conf"},
        "identity-rust": {"DIRECTORY": runtime / "rust-identity"},
        "namestore": {"DATABASE": "sqlite"},
        "namestore-sqlite": {"FILENAME": database_file(runtime), "INIT_ON_CONNECT": "YES"},
        "statistics": {"DISABLE": "YES"},
    }
    for service in EPOCHS[0]:
        settings[service].update(
            UNIXPATH=socket_file(runtime, service), PORT=0, START_ON_DEMAND="NO",
            UNIX_MATCH_UID="YES", UNIX_MATCH_GID="NO",
        )
    return "".join(f"[{section}]\n" + "".join(f"{key} = {value}\n" for key, value in entries.items()) + "\n"
                   for section, entries in settings.items())


def arguments(command):
    return command.arguments if command == ZONE_CREATE else ("-z", ZONE, *command.arguments)


def exact_recordlines(stdout, labels):
    """Compare complete groups, independent of the implementation's iteration order."""
    expected = [(f"{label}.{ZONE}:\n".encode(), f"  A {EXPIRATION_US} [r] {RECORDS[label]}\n".encode())
                for label in labels]
    lines = stdout.splitlines(keepends=True)
    return len(lines) == len(expected) * 2 and sorted(zip(lines[::2], lines[1::2])) == sorted(expected)


def expected_checks():
    return (
        {"database-starts-empty", "configured-database-is-sqlite", "restarted-original-sqlite-database",
         "configuration-before-restart-unchanged", "configuration-unchanged", "owned-runtime-removed"}
        | {name + "-opens-sqlite" for _, name in EPOCHS}
        | {command.name + "-exact-records" for command in CLIENTS if command.records is not None}
        | {command.name + "-" + check for command in (ZONE_CREATE, *CLIENTS)
           for check in ("exit", "original-services-alive")}
        | {name + "-" + check for epoch in EPOCHS for name in epoch
           for check in ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed")}
    )
