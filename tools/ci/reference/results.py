"""Decide whether a fresh daemon comparison satisfies its CI profile."""
import json

from reference.build_reference import BUILD_ORIGINS
from reference.daemon_compare.gns_delegation_contract import PROFILE as GNS_DELEGATION
from reference.daemon_compare.nat_contract import FIXTURES as NAT_REGISTRATION_PROFILES
from reference.daemon_compare.nat_test_contract import NAT_EXIT_BLOCKER
from reference.daemon_compare.peer_tcp_contract import PROFILE as PEER_TCP
from reference.daemon_compare.peer_topology import Transport
from reference.daemon_compare.profiles import DHT_PEERS, DHT_SQLITE_CASES, GNS_PEER_CASES, PROFILES
from campaign_artifacts import require_reference_manifest
from dht_peer_result import require_dht_peer_result
from dht_sqlite_result import require_dht_sqlite_result
from fs_scan_result import require_fs_scan_result
from gns_delegation_result import require_result as require_gns_delegation_result
from gns_peer_result import require_gns_peer_result
from nat_auto_result import require_nat_auto_result
from nat_result import verify as verify_nat_result
from nat_test_result import require_nat_test_result
from peer_tcp_result import require_peer_tcp_case
from retained_linux_images import RetainedLinuxImages


def observation_rows(profile, case, row):
    if profile == "dht" and case == DHT_PEERS:
        field, required = "nodes", {"c", "rust"}
    elif profile == "resolver":
        # CI always runs this profile with --private-dns.
        field, required = "profiles", {"forward-hosts", "reverse-ptr"}
    else:
        return (("local", row),)
    children = row.get(field)
    if not isinstance(children, dict) or children.keys() != required:
        raise ValueError(f"{case}: expected {field} {sorted(required)}")
    if field == "profiles" and any(not isinstance(part, dict) or part.get("status") != "passed"
                                   for part in children.values()):
        raise ValueError(f"{case}: incomplete Resolver observations")
    return children.items()


def peer_reviewer(profile):
    if profile == PEER_TCP:
        return require_peer_tcp_case
    if profile == Transport.UDP.profile:
        from peer_udp_result import require_peer_udp_case

        return require_peer_udp_case
    return None


def require_comparison_result(output, profile, origin, returncode, *, require_gns_peer_attribution=False):
    contract = PROFILES[profile]
    try:
        report = json.loads((output / "result.json").read_bytes())
    except FileNotFoundError:
        raise ValueError(f"runner exited with status {returncode} without a result") from None
    if (not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != 1
            or report.get("kind") != contract.kind or report.get("reference_profile") != (contract.reference_profile or profile)
            or report.get("reference_build_kind") != BUILD_ORIGINS[origin] or "failure" in report):
        raise ValueError(f"invalid {profile} report for {origin}")
    rows = report.get(contract.group)
    if not isinstance(rows, dict) or rows.keys() != set(contract.cases):
        raise ValueError(f"{profile}: expected {contract.group} {contract.cases}")
    if profile in {"dht", "gns", GNS_DELEGATION, PEER_TCP, Transport.UDP.profile}:
        require_reference_manifest(output, report)
    peer_replay = peer_reviewer(profile)
    capture_images = (profile in {"dht", GNS_DELEGATION} or peer_replay is not None
                      or (profile == "gns" and require_gns_peer_attribution))
    images = RetainedLinuxImages(output) if capture_images else None
    blocked = False
    for case, row in rows.items():
        if not isinstance(row, dict) or "failure" in row:
            raise ValueError(f"{case}: invalid comparison result")
        for participant, part in observation_rows(profile, case, row):
            if not isinstance(part, dict) or "failure" in part or part.get("cleanup_errors") != []:
                raise ValueError(f"{case}: missing or unsuccessful harness cleanup")
            checks = part.get("checks")
            if not isinstance(checks, list) or not checks or not all(
                    isinstance(check, dict) and check.get("passed") is True for check in checks):
                raise ValueError(f"{case}: missing or failed observations")
            if profile == "nat_test":
                blocked |= require_nat_test_result(output / case, case, part, checks, report)
            elif contract.checks is not None:
                observed = {check["name"] for check in checks if isinstance(check.get("name"), str)}
                if missing := contract.checks[case, participant] - observed:
                    raise ValueError(f"{case}/{participant}: missing {profile.upper()} observations {sorted(missing)}")
                if profile == "nat_auto":
                    require_nat_auto_result(output / case, case, part, observed)
                elif profile == "fs_directory_scanner":
                    require_fs_scan_result(output, case, part, report)
                elif profile == "dht" and case in DHT_SQLITE_CASES:
                    require_dht_sqlite_result(output / case, case, part, checks, report.get("participants"))
                elif profile == "gns" and case in GNS_PEER_CASES:
                    require_gns_peer_result(output / case, case, part, checks, report.get("participants"),
                                            images=images)
                elif profile == GNS_DELEGATION:
                    try:
                        require_gns_delegation_result(output / case, case, part, report, images)
                    except (AttributeError, IndexError, KeyError, TypeError) as error:
                        raise ValueError(f"{case}: malformed GNS delegation observation") from error
        if profile != "nat_test" and (row.get("status") != "passed" or "blocker" in row):
            raise ValueError(f"{case}: unexpected outcome {row.get('status')!r}")
        if profile == "dht" and case == DHT_PEERS:
            require_dht_peer_result(output / case, row, report, images)
    if peer_replay is not None:
        peers = set()
        for case, row in rows.items():
            observed = peer_replay(output / case, case, row, report, images=images)
            if peers & observed:
                raise ValueError(f"{case}: reused original private peer identity")
            peers.update(observed)
    if blocked:
        if returncode == 1 and report.get("status") == "blocked" and report.get("blockers") == [NAT_EXIT_BLOCKER]:
            print(f"{profile}: mandatory checks passed; upstream lifecycle blocked ({NAT_EXIT_BLOCKER})", flush=True)
            return
    elif returncode == 0 and report.get("status") == "passed" and "blockers" not in report:
        if profile in NAT_REGISTRATION_PROFILES:
            verify_nat_result(output, report, origin, profile=profile)
        return
    raise ValueError(f"runner exited with status {returncode}, result={report.get('status')!r}")
