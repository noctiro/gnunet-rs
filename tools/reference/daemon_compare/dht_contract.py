"""Public DHT comparison inputs and exact TEST-block observations."""

from enum import Enum
import re


ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
HELLO = re.compile(rb"gnunet://hello/([" + ALPHABET + rb"]{52})/([" + ALPHABET
                   + rb"]{103})/([0-9]+)(?:\?([^\s#]*))?\n")
TEST_KEY = re.compile("[" + ALPHABET.decode("ascii") + "]{103}")
C_IPV4_PORT = 6666
RUNTIME_PREFIX = "gn-dht-"
DHT_PEERS = "DHTU-IP-peers"
TEST_MONITOR_ARGS = ("-t", "8", "-T", "30 s")

RUST_TARGETS = {
    f"rust_{role}": ("bin", binary, f"apps/{owner}/Cargo.toml")
    for role, binary, owner in (
        ("client", "gnunet-dht-get", "gnunet-dht-get"),
        ("put", "gnunet-dht-put", "gnunet-dht"),
        ("monitor", "gnunet-dht-monitor", "gnunet-dht"),
        ("hello", "gnunet-dht-hello", "gnunet-dht-hello"),
        ("service", "gnunet-service-dht", "gnunet-service-dht"),
        ("pils", "gnunet-service-pils", "gnunet-service-pils"),
    )
}


class CacheMode(Enum):
    HEAP = "heap"
    MEMORY = "memory"
    TEMPORARY = "temporary"


DHT_SQLITE_CASES = {f"{direction}-sqlite-{mode}": (direction, mode)
                    for mode in ("memory", "temporary") for direction in ("C-to-Rust", "Rust-to-C")}
DHT_SQLITE_CHECKS = {
    case: {"sqlite-cache-empty", "sqlite-cache-hit", "sqlite-cache-hit-before-stop",
           "sqlite-cache-restart-miss", "sqlite-cache-restart-hit", "sqlite-mode-observed",
           "sqlite-restart-get-observed", "sqlite-restart-same-peer", "sqlite-restart-same-listener",
           "configuration-unchanged"}
    | {f"{daemon}-{check}" for daemon in ("dht", "dht-restarted")
       for check in ("owns-listener", "graceful-exit", "stopped-on-request", "socket-removed")}
    | ({"sqlite-pressure-hit"} if direction == "C-to-Rust" else set())
    | ({"sqlite-temporary-retired"} if mode == "temporary" else set())
    for case, (direction, mode) in DHT_SQLITE_CASES.items()
}


def configuration(runtime, udp_port, cache: CacheMode, *, cache_records=None):
    sections = [f"[PATHS]\nGNUNET_HOME = {runtime}\nGNUNET_USER_RUNTIME_DIR = {runtime}\n"
                f"[PEER]\nPRIVATE_KEY = {runtime}/peer.key"]
    settings = {
        "pils": "",
        "statistics": f"\nDATABASE = {runtime}/statistics.db",
        "dht": "\nBUCKET_SIZE = 4\nCACHE_RESULTS = YES\nDISABLE_TRY_CONNECT = YES",
    }
    for name, extra in settings.items():
        sections.append(f"[{name}]\nUNIXPATH = {runtime}/{name}.sock\nPORT = 0\n"
                        "HOSTNAME = 127.0.0.1\nBINDTO = 127.0.0.1\nSTART_ON_DEMAND = NO\n"
                        f"UNIX_MATCH_UID = YES\nUNIX_MATCH_GID = NO{extra}")
    backend = "heap" if cache is CacheMode.HEAP else "sqlite"
    rust_cache_limit = "" if cache_records is None else f"\nCACHE_RECORDS = {cache_records}"
    sections.extend((f"[dhtcache]\nDATABASE = {backend}\nQUOTA = 4 MB\nDISABLE_BF_RC = YES",
                     "[dhtu-gnunet]\nENABLED = NO", f"[dhtu-ip]\nENABLED = YES\nNSE = 2\nUDP_PORT = {udp_port}",
                     f"[dht-rust]\nIP_BIND = 127.0.0.1{rust_cache_limit}"))
    if cache is not CacheMode.HEAP:
        in_memory = "YES" if cache is CacheMode.MEMORY else "NO"
        sections.append(f"[datacache-sqlite]\nIN_MEMORY = {in_memory}")
    return "\n".join(sections) + "\n"


def dht_daemon_roles(direction):
    """Participant roles in their original launch order."""
    if direction == "C-to-Rust":
        return {"pils": "rust_pils", "dht": "rust_service", "dht-restarted": "rust_service"}
    if direction == "Rust-to-C":
        return {"statistics": "c_statistics", "pils": "c_pils", "dht": "c_service", "dht-restarted": "c_service"}
    raise ValueError(f"unsupported DHT comparison direction: {direction}")


def get_arguments(key):
    return ["-K", "-k", key, "-t", "8", "-r", "2", "-T", "500 ms", "-x"]


def put_arguments(key, data, replicas=2):
    return ["-K", "-k", key, "-t", "8", "-r", str(replicas), "-e", "forever", "-d", data, "-x"]


def test_result(data):
    return f"Result 0, type 8:\n{data}\n".encode("ascii")


def test_get_line(index, key):
    return f"GET #{index}: type 8, key `{key}'"
