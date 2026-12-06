"""The private NAMECACHE SQLite replacement and deletion across restarts."""

from typing import NamedTuple


PROFILE = "namecache"
RUN_KIND = "official-c-namecache-sqlite"
RUNTIME_PREFIX = "gn-namecache-"
CONFIG = "namecache.conf"
SOCKET = "namecache.sock"
FIRST = "first.block"
REPLACEMENT = "replacement.block"
CHECKPOINTS = ("ready_images", "pre_stop_images")
SERVICES = ("namecache", "namecache-restarted", "namecache-after-delete")
DIRECTIONS = {"C-to-Rust": ("c_client", "rust_service"), "Rust-to-C": ("rust_client", "c_service")}
RUST_TARGETS = {
    "rust_client": ("example", "namecache-client", "adapters/namecache-client-std/Cargo.toml"),
    "rust_service": ("bin", "gnunet-service-namecache", "apps/gnunet-service-namecache/Cargo.toml"),
}


class Request(NamedTuple):
    name: str
    mode: str
    block: str


REQUESTS = (
    (Request("initial-miss", "miss", FIRST), Request("seed-first", "seed", FIRST),
     Request("first-hit", "hit", FIRST), Request("seed-replacement", "seed", REPLACEMENT),
     Request("replacement-hit", "hit", REPLACEMENT)),
    (Request("restart-hit", "hit", REPLACEMENT), Request("delete", "delete", REPLACEMENT),
     Request("deleted-miss", "miss", FIRST)),
    (Request("durable-miss", "miss", FIRST),),
)

RESTART_CHECKS = (
    ("configuration-before-restart-unchanged", "restarted-original-sqlite-database"),
    ("configuration-before-delete-restart-unchanged", "after-delete-original-sqlite-database"),
)


def database_file(runtime):
    return runtime / "cache" / "namecache.db"


def configuration(runtime):
    return f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_USER_RUNTIME_DIR = {runtime}

[namecache]
UNIXPATH = {runtime / SOCKET}
PORT = 0
HOSTNAME = localhost
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
DATABASE = sqlite

[namecache-sqlite]
FILENAME = {database_file(runtime)}

[statistics]
DISABLE = YES
"""


def expected_stdout(actor, mode):
    return f"PASS {actor}-namecache-client mode={mode}\n".encode("ascii")


def observe_client(harness, name, argv, implementation, action, env, *, timeout=15):
    logs = harness.command_logs(name, argv, env=env, timeout=timeout)
    expected = expected_stdout(implementation, action)
    with logs.stdout.open("rb") as stream:
        harness.check(name + "-exact-result", stream.read(len(expected) + 1) == expected)


def expected_checks(direction):
    requests = tuple(request for epoch in REQUESTS for request in epoch)
    checks = {
        "configuration-unchanged", "owned-runtime-removed", "distinct-blocks", "blocks-unchanged",
        "database-starts-empty", "configured-storage-created", "configured-storage-is-sqlite",
        "fixture-exit", "fixture-exact-result",
    }
    checks.update(check for restart in RESTART_CHECKS for check in restart)
    checks.update(f"{name}-{check}" for name in SERVICES for check in (
        "owns-listener", "listening", "opens-sqlite", "graceful-exit", "stopped-on-request", "socket-removed",
    ))
    checks.update(f"{request.name}-{check}" for request in requests
                  for check in ("exit", "exact-result", "original-service-alive"))
    if DIRECTIONS[direction][0] == "c_client":
        checks.update(f"{request.name}-verified-{check}" for request in requests if request.mode == "miss"
                      for check in ("exit", "exact-result"))
    return checks
