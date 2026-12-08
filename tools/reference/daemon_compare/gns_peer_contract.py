"""Shared inputs for the direct IPv4 GNS publication comparison."""

from .gns_local_contract import RECORD_LIFETIME_US, ZONE


LABEL = "peer-record"
PRIVATE_ADDRESS = "192.0.2.81"
PUBLIC_ADDRESS = "2001:db8::81"
RECORDS = (("A", PRIVATE_ADDRESS, "r", RECORD_LIFETIME_US),
           ("AAAA", PUBLIC_ADDRESS, "pr", 2 * RECORD_LIFETIME_US))
IMPORT_FILENAME = "peer-import.records"
WITNESS_FILENAME = "peer-wire.json"
DHT_CLIENT_CONFIG = "dht-client.conf"
DHT_MONITOR_ARGS = ("-t", "11", "-T", "90 s")
PUBLIC_RESOLVER_CONFIG = "public-resolver.conf"
RELAY_SOCKET = "dht-relay.sock"
IMAGE_PHASES = ("ready_images", "pre_stop_images")
NODE_DEPENDENCIES = ("statistics", "pils", "revocation", "namecache")
RUN_KIND = "official-c-gns"
GNS_PEER_CASES = {"peer-C-to-Rust": "c", "peer-Rust-to-C": "rust"}
GNS_PEER_CHECKS = (
    {"peer-create-zone-exit", "peer-zone-key", "peer-import-exit", "peer-source-exact-local",
     "peer-offer-distinct-peers", "peer-offer-exit", "peer-put-observed", "peer-isolated-exit",
     "peer-isolated-miss", "peer-reoffer-distinct-peers", "peer-reoffer-exit",
     "peer-requester-identity-preserved", "peer-source-identity-preserved", "peer-remote-exit", "peer-source-remote-get",
     "peer-remote-public-only", "peer-restarted-result-observed", "peer-remote-exact-block",
     "configuration-unchanged", "owned-runtime-removed"}
    | {f"{daemon}-{check}"
       for daemon in ("source-publisher", "source-dht", "source-gns", "requester-dht", "requester-dht-restarted",
                      "requester-gns")
       for check in ("owns-listener", "graceful-exit", "stopped-on-request", "socket-removed")}
    | {f"{monitor}-{check}"
       for monitor in ("source-monitor", "warm-requester-monitor", "cold-requester-monitor")
       for check in ("graceful-exit", "stopped-on-request")}
)


def import_bytes():
    return (f"{LABEL}.{ZONE}:\n" + "".join(f"  {kind} {lifetime} [{flags}] {address}\n"
                                         for kind, address, flags, lifetime in RECORDS)).encode("ascii")


def daemon_roles(source):
    """Map each long-lived process, including the two requester epochs, to its build actor."""
    reader = {"c": "rust", "rust": "c"}[source]
    return {
        **{f"{side}-{role}": f"{side}_{role}" for side in ("c", "rust") for role in ("arm", *NODE_DEPENDENCIES)},
        "source-identity": f"{source}_identity_service",
        "source-namestore": f"{source}_namestore",
        "source-dht": f"{source}_dht",
        "source-monitor": f"{source}_dht_monitor",
        "requester-dht": f"{reader}_dht",
        "warm-requester-monitor": f"{reader}_dht_monitor",
        "peer-offer-route-monitor": "rust_dht_monitor",
        "source-publisher": f"{source}_zonemaster",
        "source-gns": f"{source}_service",
        "requester-dht-restarted": f"{reader}_dht",
        "requester-gns": f"{reader}_service",
        "cold-requester-monitor": f"{reader}_dht_monitor",
        "peer-reoffer-route-monitor": "rust_dht_monitor",
    }
