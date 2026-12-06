"""Exact backup and process contract for the native DATASTORE comparison."""
from hashlib import sha512
from struct import Struct
from typing import NamedTuple


PROFILE = "datastore"
CONFIG = "datastore.conf"
RUNTIME_PREFIX = "gn-datastore-"
BACKUP_MAGIC = b"GNUNETDATASTORE1"
SQLITE_MAGIC = b"SQLite format 3\0"
SQLITE_PLUGIN = "libgnunet_plugin_datastore_sqlite.so"
_RECORD = Struct("!5IQ64s")
_BLOCK_TYPE_TEST = 8
_EXPIRATION_2100 = 4_102_444_800_000_000

RUST_TARGETS = {
    "rust_client": ("bin", "gnunet-datastore", "apps/gnunet-datastore/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-datastore", "apps/gnunet-service-datastore/Cargo.toml"),
}


class ClientCommand(NamedTuple):
    name: str
    flag: str
    filename: str


CLIENTS = (
    ClientCommand("dump-empty", "--dump", "dump-empty.backup"),
    ClientCommand("insert-fixture", "--insert", "seed.backup"),
    ClientCommand("dump-stored", "--dump", "dump-stored.backup"),
    ClientCommand("dump-after-restart", "--dump", "dump-after-restart.backup"),
)

DATASTORE_SERVICES = ("datastore", "datastore-restarted")
STATISTICS = "statistics"
SERVICE_ROLES = {
    "C-to-Rust": dict.fromkeys(DATASTORE_SERVICES, "rust_service"),
    "Rust-to-C": {STATISTICS: "c_statistics", **dict.fromkeys(DATASTORE_SERVICES, "c_service")},
}

_DATASTORE_CHECKS = frozenset(
    {"database-starts-empty", "insert-fixture-exit", "configured-database-is-sqlite",
     "restarted-original-sqlite-database", "configuration-before-restart-unchanged",
     "configuration-unchanged", "owned-runtime-removed"}
    | {f"{command.name}-{check}" for command in CLIENTS if command.flag == "--dump"
       for check in ("exit", "exact-backup")}
    | {f"{name}-{check}" for name in DATASTORE_SERVICES
       for check in ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed")}
)


def expected_checks(direction):
    if direction == "C-to-Rust":
        return _DATASTORE_CHECKS | {f"{name}-initialized-stdout" for name in DATASTORE_SERVICES}
    if direction == "Rust-to-C":
        return _DATASTORE_CHECKS | {f"{STATISTICS}-{check}" for check in (
            "owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed")}
    raise ValueError(f"unknown DATASTORE direction: {direction}")


def fixture_record(value, priority, anonymity, replication, expiration):
    return _RECORD.pack(len(value), _BLOCK_TYPE_TEST, priority, anonymity, replication,
                        expiration, sha512(value).digest()) + value


BACKUP = BACKUP_MAGIC + b"".join((
    fixture_record(b"reference\0first\xff", 17, 0, 3, _EXPIRATION_2100),
    fixture_record(b"reference\xffsecond\0", 41, 2, 7, _EXPIRATION_2100 + 1_000_000),
))

BACKUPS = {
    CLIENTS[1].filename: BACKUP,
    CLIENTS[0].filename: BACKUP_MAGIC,
    **{command.filename: BACKUP for command in CLIENTS[2:]},
}


def database_file(runtime, direction):
    return runtime / ("rust" if direction == "C-to-Rust" else "c") / "records.db"


def configuration(runtime, database):
    return f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_DATA_HOME = {database.parent}
GNUNET_RUNTIME_DIR = {runtime}
GNUNET_USER_RUNTIME_DIR = {runtime}

[datastore]
UNIXPATH = {runtime / 'datastore.sock'}
PORT = 0
HOSTNAME = localhost
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
DATABASE = sqlite
QUOTA = 32 MB
BLOOMFILTER = {database.parent / 'bloomfilter'}

[datastore-sqlite]
FILENAME = {database}

[statistics]
UNIXPATH = {runtime / 'statistics.sock'}
PORT = 0
HOSTNAME = localhost
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
DATABASE = {database.parent / 'statistics.dat'}
"""
