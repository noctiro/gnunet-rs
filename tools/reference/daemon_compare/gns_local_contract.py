"""The finite private A/AAAA publication and opposing GNS lookup contract."""

from typing import NamedTuple

PROFILE = "gns_local"
REFERENCE_PROFILE = "gns"
RUN_KIND = "official-c-gns-local"
RUNTIME_PREFIX = "gn-gns-"
ZONE = "comparison"
RECORDS = (("ipv4", "A", "192.0.2.61"), ("ipv6", "AAAA", "2001:db8::61"))
RECORD_LIFETIME = "1 h"
RECORD_LIFETIME_US = 3_600_000_000
CONFIGURATIONS = {
    "service": "service.conf", "client": "lookup.conf", "arm": "arm.conf", "client_arm": "client-arm.conf",
}
DIRECTIONS = {"C-to-Rust": ("c", "rust"), "Rust-to-C": ("rust", "c")}
SERVICE_ORDER = (
    ("statistics", "statistics"), ("pils", "pils"), ("dht", "dht"),
    ("revocation", "revocation"), ("identity-service", "identity"),
    ("namecache", "namecache"), ("namestore", "namestore"),
)
RESOLUTION_SERVICES = (("zonemaster", "zonemaster"), ("service", "gns"))
IMAGE_PHASES = ("private_publication_images", "pre_stop_images")
STATISTICS_WATCH_BUILD = "statistics-watch-build.json"


class RustBinary(NamedTuple):
    program: str
    package: str
    owner: str
    source: str
    features: tuple[str, ...] = ()

    @property
    def cargo_log_target(self):
        return "bin", self.program, f"{self.owner}/Cargo.toml"


def app(program, *, package=None):
    return RustBinary(program, package or program, "apps/" + program, "src/main.rs")


RUST_TARGETS = {
    "rust_client": app("gnunet-gns", package="gnunet-gns-command"),
    "rust_service": app("gnunet-service-gns"),
    "rust_statistics": app("gnunet-service-statistics"),
    "rust_arm": app("gnunet-service-arm"),
    "rust_pils": app("gnunet-service-pils"),
    "rust_dht": app("gnunet-service-dht"),
    "rust_revocation": app("gnunet-service-revocation"),
    "rust_identity_service": app("gnunet-service-identity"),
    "rust_identity_cli": RustBinary("gnunet-identity", "gnunet-cli", "apps/gnunet-cli",
                                   "src/bin/gnunet-identity.rs", ("identity",)),
    "rust_namecache": app("gnunet-service-namecache"),
    "rust_namestore": app("gnunet-service-namestore"),
    "rust_namestore_cli": RustBinary("gnunet-namestore", "gnunet-cli", "apps/gnunet-cli",
                                    "src/bin/gnunet-namestore.rs", ("namestore",)),
    "rust_zonemaster": app("gnunet-service-zonemaster"),
    "rust_dht_hello": app("gnunet-dht-hello"),
    "rust_dht_monitor": RustBinary("gnunet-dht-monitor", "gnunet-dht-command", "apps/gnunet-dht", "src/monitor.rs"),
    "rust_helper": RustBinary("gnunet-arm-spawn-helper", "gnunet-arm-client-host", "adapters/arm-client-std",
                              "src/bin/gnunet-arm-spawn-helper.rs"),
}
RUST_BUILD_TARGETS = {role: target for role, target in RUST_TARGETS.items() if role != "rust_statistics"}
RUST_LOG_TARGETS = {role: target.cargo_log_target for role, target in RUST_BUILD_TARGETS.items()}


def daemon_roles(direction):
    client, service = DIRECTIONS[direction]
    return {
        "arm": service + "_arm", "client-arm": client + "_arm",
        **{name: service + "_" + role.replace("-", "_") for role, name in (*SERVICE_ORDER, *RESOLUTION_SERVICES)},
    }


ADDRESS_CHECKS = (
    {"create-zone-exit", "get-zone-exit", "public-zone-key", "publish-a-exit", "publish-aaaa-exit",
     "list-private-exit", "namestore-private-records", "local-cache-projection", "namecache-storage-created",
     "namecache-sqlite-storage", "reconciliation-inactive", "configuration-unchanged"}
    | {f"lookup-{kind}-{check}" for kind in ("a", "aaaa")
       for check in ("exit", "exact-answer")}
    | {f"{daemon}-{check}" for daemon in daemon_roles("C-to-Rust")
       for check in ("owns-listener", "listening", "graceful-exit", "stopped-on-request", "socket-removed")}
)
CHECKS = ADDRESS_CHECKS | {"namecache-opens-sqlite", "owned-runtime-removed",
                           "lookup-a-original-gns-alive", "lookup-aaaa-original-gns-alive"}


def endpoint(runtime, name):
    return {"UNIXPATH": runtime / (name + ".sock"), "PORT": 0, "HOSTNAME": "127.0.0.1",
            "UNIX_MATCH_UID": "YES", "UNIX_MATCH_GID": "NO", "START_ON_DEMAND": "NO",
            "IMMEDIATE_START": "NO"}


def arm_endpoint(runtime, name):
    # C ARM requires a mode even with no child services in its configuration.
    return endpoint(runtime, name) | {"START_SYSTEM_SERVICES": "NO", "START_USER_SERVICES": "YES"}


def namecache_database(runtime):
    return runtime / "data" / "namecache.db"


def local_configuration_sections(runtime, *, c_service, rust_helper):
    data = namecache_database(runtime).parent
    paths = {"GNUNET_HOME": runtime, "GNUNET_USER_RUNTIME_DIR": runtime,
             "GNUNET_RUNTIME_DIR": runtime, "GNUNET_DATA_HOME": data}
    arm, client_arm = (arm_endpoint(runtime, name) for name in ("arm", "client-arm"))
    service = {name: endpoint(runtime, name) for _, name in (*SERVICE_ORDER, *RESOLUTION_SERVICES)}
    # Empty revocation state does not require a reconciliation connection.
    service.update(PATHS=paths, arm=arm, core=endpoint(runtime, "core"),
                   setu=endpoint(runtime, "setu"), PEER={"PRIVATE_KEY": data / "peer.key"})
    service["identity"].update(EGODIR=data / "c-egos", SUBSYSTEM_CFG=data / "c-identity.conf")
    service["statistics"].update(DATABASE=data / "statistics.db")
    service["pils"].update(SECRET_KEY_FILE=data / "pils.key")
    service["revocation"].update(DATABASE=data / "revocation.db", WORKBITS=22, EPOCH_DURATION="365 d")
    service["gns"].update(INTERCEPT_DNS="NO")
    service["namecache"].update(DATABASE="sqlite", DISABLE="NO")
    service["namestore"].update(DATABASE="sqlite", CACHE_KEYS="YES")
    service["zonemaster"].update(WORKER_COUNT=1)
    service["dht"].update(BUCKET_SIZE=4, CACHE_RESULTS="YES", DISABLE_TRY_CONNECT="YES")
    service.update({
        "identity-rust": {"DIRECTORY": data / "rust-egos"},
        "namecache-sqlite": {"FILENAME": namecache_database(runtime)},
        "namestore-sqlite": {"FILENAME": data / "namestore.db", "INIT_ON_CONNECT": "YES"},
        "zonemaster-rust": {"NONCE_DIRECTORY": data / "publication"},
        "dhtcache": {"DATABASE": "heap", "QUOTA": "4 MB", "DISABLE_BF_RC": "YES"},
        "dhtu-gnunet": {"ENABLED": "NO"},
        "dhtu-ip": {"ENABLED": "YES", "NSE": 2, "UDP_PORT": 6666 if c_service else 0},
        "dht-rust": {"IP_BIND": "127.0.0.1"},
    })

    def manager(settings, *, official):
        sections = {"PATHS": paths, "arm": settings}
        if not official:
            sections["arm-rust"] = {"SPAWN_HELPER": rust_helper}
        return sections

    return {"service": service, "client": {"PATHS": paths, "arm": client_arm, "gns": service["gns"]},
            "arm": manager(arm, official=c_service), "client_arm": manager(client_arm, official=not c_service)}


def configuration_bytes(sections):
    rows = []
    for section, values in sections.items():
        rows.append(f"[{section}]\n")
        for key, value in values.items():
            value = str(value)
            if any(char in value for char in "\n\r\0"):
                raise ValueError("GNS comparison configuration values must fit on one line")
            rows.append(f"{key} = {value}\n")
        rows.append("\n")
    return "".join(rows).encode("utf-8")
