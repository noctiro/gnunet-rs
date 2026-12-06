"""Public report contracts shared by the Linux comparison runners and their CI consumer."""
from __future__ import annotations

from typing import NamedTuple

from . import arm_activation_contract as arm_activation
from .arm_contract import ARM_CHECKS
from .datastore_contract import expected_checks as datastore_checks
from .dht_contract import DHT_PEERS, DHT_SQLITE_CASES, DHT_SQLITE_CHECKS
from .fs_scan_contract import DEPTH_WIRE, SCAN_CASES
from . import gns_delegation_contract as gns_delegation, gns_local_contract as gns_local
from .gns_peer_contract import GNS_PEER_CASES, GNS_PEER_CHECKS, RUN_KIND as GNS_KIND
from .namecache_contract import PROFILE as NAMECACHE, RUN_KIND as NAMECACHE_KIND, expected_checks as namecache_checks
from .namestore_contract import expected_checks as namestore_checks
from . import nat_contract, nat_test_contract, peer_tcp_contract
from .peer_topology import CASES as PEER_CASES, PEER_CHECKS, Transport
from .peerstore_contract import expected_checks as peerstore_checks


DIRECTIONS = ("C-to-Rust", "Rust-to-C")
GNS_LOCAL = gns_local.PROFILE
# A HELLO write alone cannot establish peer connectivity.
_DHT_MONITOR = {"public-hello-url", "observed-get", "observed-put"}
_DHT_TRANSFER = _DHT_MONITOR | {"local-test-block", "isolated-cache-miss", "remote-test-block"}
_DHT_RESTARTED = {"peer-result-source-cache", "peer-result-remote-get", "peer-result-same-requester",
                  "peer-result-restarted-cache-miss", "peer-result-exact-block", "peer-result-monitor-response",
                  "dht-restarted-owns-listener", "dht-restarted-stopped-on-request", "dht-restarted-graceful-exit",
                  "dht-restarted-socket-removed"}
DHT_CHECKS = {
    "local": _DHT_MONITOR | {"cached-test-block", "cached-get"},
    "c": _DHT_TRANSFER | _DHT_RESTARTED | {"offer-peer-hello-exit", "reoffer-peer-hello-exit"},
    "rust": _DHT_TRANSFER | _DHT_RESTARTED | {"advertised-loopback-endpoint", "distinct-peer-identities"},
}
_NAT_AUTO_COMMON = {
    "no-proposal-exit", "no-proposal-exits-without-service", "nat-auto-service-owns-listener",
    "preview-exit", "preview-keeps-configuration", "publish-exit",
    "nat-auto-service-stopped-on-request", "nat-auto-service-graceful-exit",
    "socket-removed", "service-configuration-unchanged",
}
NAT_AUTO_CHECKS = {
    "C-to-Rust": _NAT_AUTO_COMMON
    | {f"c-api-{case}-{check}" for case in ("change", "no-change")
       for check in ("exit", "received-reply", "proposal", "keeps-configuration")}
    | {f"{phase}-{check}" for phase in ("preview", "publish")
       for check in ("received-successful-unclassified-reply", "proposal-display")},
    "Rust-to-C": _NAT_AUTO_COMMON
    | {f"{phase}-{check}" for phase in ("preview", "publish", "repeat") for check in ("proposal", "messages")}
    | {"only-enable-upnp-changed", "repeat-exit", "repeat-keeps-configuration"},
}
DNS_CALLER_CHECKS = {"dns-owns-listener", "dns-initialized-stdout", "public-api-answered-query",
                     "helper-correlated-dns-reply", "dns-client-graceful-exit", "dns-graceful-exit",
                     "helper-connection-closed", "dns-socket-removed"}
FS_METADATA_CHECKS = {"identity-owns-listener", "datastore-owns-listener", "publish-uri-exit",
                      "ksk-authenticated-c-metadata", "sks-authenticated-c-metadata",
                      "identity-stopped-on-request", "datastore-stopped-on-request",
                      "identity-socket-removed", "datastore-socket-removed", "configuration-unchanged"}
FS_SCANNER_CHECKS = (
    {"installed-helper-unchanged", "helper-closed-stdout", f"{DEPTH_WIRE}-exit", f"{DEPTH_WIRE}-frames"}
    | {f"{case}-{check}" for case in SCAN_CASES
       for check in ("exit", "c-outcome", "actor-images")}
)
PILS_CHECKS = (
    {"pils-identity-exit", "one-canonical-pils-identity", "configuration-unchanged", "peer-key-unchanged"}
    | {f"{phase}-{check}"
       for phase in ("pils-client", "hello-replay", "hello-after-restart")
       for check in ("exit", "exact-result", "original-service-alive")}
    | {f"{name}-{check}"
       for name in ("pils", "pils-restarted")
       for check in ("owns-listener", "graceful-exit", "stopped-on-request", "socket-removed")}
)
GNS_CHECKS = (
    gns_local.ADDRESS_CHECKS | {"delegation-create-parent-exit", "delegation-read-parent-exit", "delegation-parent-key"}
    | {f"delegate-{kind}-{operation}-{check}"
       for kind in ("pkey", "edkey") for operation in ("key", "answer") for check in ("exit", "exact")}
)
GNS_WITHDRAWAL_CHECKS = (
    {"publish-monitor-label-exit", "update-monitor-label-exit", "withdraw-no-public-put"}
    | {f"zonemaster-restarted-{check}"
       for check in ("owns-listener", "graceful-exit", "stopped-on-request", "socket-removed")}
    | {f"withdraw-{source}-{check}"
       for source in ("inventory", "monitor")
       for check in ("original-answer", "delete-exit", "authoritative-delete", "stale-row-discarded",
                     "local-miss", "single-cache-write")}
)
GNS_REPLACEMENT_CHECKS = (
    {"replace-monitor-publish-original-exit", "replace-monitor-write-stale-exit", "replace-monitor-commit-exit",
     "replace-monitor-original-answer", "replace-monitor-authoritative-replacement", "replace-monitor-stale-row-discarded",
     "replace-monitor-local-exact", "replace-monitor-cache-readback", "replace-monitor-public-only",
     "replace-monitor-dht-readback", "replace-monitor-single-cache-write", "replace-monitor-single-public-put"}
    | {f"gns-public-{check}"
       for check in ("owns-listener", "graceful-exit", "stopped-on-request", "socket-removed")}
)
GNS_NAMECACHE_RECOVERY_CHECKS = {
    f"recover-namecache-{check}"
    for check in ("local-miss", "import-exit", "readback-disconnected", "inventory-replayed",
                  "fresh-cache-before-put", "local-exact", "public-exit", "public-only", "dht-readback")
}


class Comparison(NamedTuple):
    runner: str
    kind: str
    group: str = "directions"
    cases: tuple[str, ...] = DIRECTIONS
    # Required observations for the exact (case, participant) in the report.
    checks: dict[tuple[str, str], set[str]] | None = None
    reference_profile: str | None = None
    arguments: tuple[str, ...] = ()


def local_checks(by_case):
    return {(case, "local"): checks for case, checks in by_case.items()}


GNS_EXTENDED_LOCAL_CHECKS = local_checks({
    "C-to-Rust": GNS_CHECKS | GNS_WITHDRAWAL_CHECKS | GNS_REPLACEMENT_CHECKS | GNS_NAMECACHE_RECOVERY_CHECKS,
    "Rust-to-C": GNS_CHECKS,
})
NAT_REGISTRATION = Comparison("nat_daemons.py", nat_contract.RUN_KIND,
                              checks=local_checks(dict.fromkeys(nat_contract.DIRECTIONS, nat_contract.CHECKS)))


def peer_comparison(transport, checks):
    return Comparison("peer_daemons.py", transport.comparison_kind, "cases", tuple(PEER_CASES),
                      local_checks(dict.fromkeys(PEER_CASES, checks)),
                      arguments=("--comparison-profile", transport.profile))


PROFILES = {
    "resolver": Comparison("resolver_daemons.py", "official-c-resolver-ipc"),
    "arm": Comparison("arm_daemons.py", "official-c-arm-daemon-ipc",
                      checks=local_checks(dict.fromkeys(DIRECTIONS, ARM_CHECKS))),
    arm_activation.COMPARISON: Comparison("arm_activation.py", arm_activation.RUN_KIND,
                                          reference_profile=arm_activation.REFERENCE_PROFILE,
                                          checks=local_checks(dict.fromkeys(DIRECTIONS, arm_activation.CHECKS))),
    nat_contract.PROFILE: NAT_REGISTRATION,
    nat_contract.IPV6_PROFILE: NAT_REGISTRATION._replace(reference_profile=nat_contract.PROFILE,
                                                         arguments=("--comparison-profile", nat_contract.IPV6_PROFILE)),
    nat_test_contract.PROFILE: Comparison("nat_test.py", nat_test_contract.RUN_KIND, "cases",
                                         tuple(nat_test_contract.NAT_CASES)),
    "nat_auto": Comparison("nat_auto.py", "official-c-nat-auto-proposal", checks=local_checks(NAT_AUTO_CHECKS)),
    "dht": Comparison("dht_daemons.py", "official-c-dht", "cases",
                      (*DIRECTIONS, DHT_PEERS, *DHT_SQLITE_CASES),
                      local_checks(dict.fromkeys(DIRECTIONS, DHT_CHECKS["local"]) | DHT_SQLITE_CHECKS)
                      | {(DHT_PEERS, peer): DHT_CHECKS[peer] for peer in ("c", "rust")}),
    "core": Comparison("core_daemons.py", "official-c-core-self-loop"),
    Transport.TCP.profile: peer_comparison(Transport.TCP, peer_tcp_contract.CHECKS),
    Transport.UDP.profile: peer_comparison(Transport.UDP, PEER_CHECKS | {
        "owned-udp-bindings", "original-udp-bindings-retained",
    }),
    "pils": Comparison("pils_daemons.py", "official-c-pils",
                       checks=local_checks(dict.fromkeys(DIRECTIONS, PILS_CHECKS))),
    "datastore": Comparison("datastore_daemons.py", "official-c-datastore-sqlite",
                            checks=local_checks({direction: datastore_checks(direction) for direction in DIRECTIONS})),
    "peerstore": Comparison("peerstore_daemons.py", "official-c-peerstore",
                            checks=local_checks({direction: peerstore_checks(direction) for direction in DIRECTIONS})),
    NAMECACHE: Comparison("namecache_daemons.py", NAMECACHE_KIND,
                          checks=local_checks({direction: namecache_checks(direction) for direction in DIRECTIONS})),
    "namestore": Comparison("namestore_daemons.py", "official-c-namestore",
                            checks=local_checks(dict.fromkeys(DIRECTIONS, namestore_checks()))),
    "gns": Comparison("gns_daemons.py", GNS_KIND,
                      cases=(*DIRECTIONS, *GNS_PEER_CASES),
                      checks=GNS_EXTENDED_LOCAL_CHECKS | local_checks(dict.fromkeys(GNS_PEER_CASES, GNS_PEER_CHECKS))),
    GNS_LOCAL: Comparison("gns_daemons.py", gns_local.RUN_KIND,
                          checks=local_checks(dict.fromkeys(DIRECTIONS, gns_local.CHECKS)),
                          reference_profile=gns_local.REFERENCE_PROFILE, arguments=("--comparison-profile", GNS_LOCAL)),
    gns_delegation.PROFILE: Comparison("gns_daemons.py", gns_delegation.RUN_KIND,
                                     checks=local_checks(dict.fromkeys(DIRECTIONS, gns_delegation.CHECKS)),
                                     reference_profile=gns_local.REFERENCE_PROFILE,
                                     arguments=("--comparison-profile", gns_delegation.PROFILE)),
    "dns_caller": Comparison("dns_daemons.py", "official-c-dns-pre-resolution", cases=("C-to-Rust",),
                             checks=local_checks({"C-to-Rust": DNS_CALLER_CHECKS})),
    "fs_metadata": Comparison("fs_metadata.py", "official-c-fs-publication-metadata", cases=("Rust-to-C",),
                              checks=local_checks({"Rust-to-C": FS_METADATA_CHECKS})),
    "fs_directory_scanner": Comparison("fs_directory_scanner.py", "official-c-fs-directory-scanner",
                                       cases=("C-to-Rust",),
                                       checks=local_checks({"C-to-Rust": FS_SCANNER_CHECKS})),
    "secretsharing_caller": Comparison("secretsharing_singleton.py", "official-c-secretsharing-singleton",
                                       cases=("C-to-Rust",)),
}
