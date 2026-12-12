"""Decide whether a fresh daemon comparison satisfies its CI profile."""
from functools import partial
import json
import sys

from reference.build_reference import BUILD_ORIGINS
from reference.daemon_compare.gns_delegation_contract import PROFILE as GNS_DELEGATION
from reference.daemon_compare.nat_contract import FIXTURES as NAT_REGISTRATION_PROFILES
from reference.daemon_compare.nat_test_contract import NAT_EXIT_BLOCKER
from reference.daemon_compare.peer_tcp_contract import PROFILE as PEER_TCP
from reference.daemon_compare.peer_topology import Transport
from reference.daemon_compare.peerstore_contract import MONITOR_BLOCKER, PROFILE as PEERSTORE, unavailable_checks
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
from peer_tcp_result import require_live_peer_tcp_case
from peerstore_result import require_monitor_disconnect
from retained_linux_images import RetainedLinuxImages


def failure_lines(profile, report):
    """Show case failures from the runner without printing payloads or logs."""
    if isinstance(reason := report.get("failure"), str):
        yield reason
    contract = PROFILES[profile]
    rows = report.get(contract.group)
    if not isinstance(rows, dict):
        return
    for case in contract.cases:
        row = rows.get(case)
        if not isinstance(row, dict) or row.get("status") != "failed":
            continue
        reason = row.get("failure")
        detail = ""
        checks = row.get("checks")
        if isinstance(checks, list):
            for check in checks:
                if isinstance(check, dict) and check.get("passed") is False:
                    observation = check.get("observation")
                    if isinstance(observation, dict):
                        actual, expected = observation.get("actual"), observation.get("expected")
                        if type(actual) is int and type(expected) is int:
                            detail = f" (actual={actual}, expected={expected})"
                    if not isinstance(reason, str) and isinstance(name := check.get("name"), str):
                        reason = name
                    break
        yield f"{case}: {reason if isinstance(reason, str) else 'failed'}{detail}"


def print_failure(profile, failure):
    # Collapse multiline exceptions into one bounded plain-text CI line.
    text = "".join(char if char.isprintable() else " " for char in failure[:300])
    print(f"{profile}: {text}", file=sys.stderr)


def record_failure(output, profile, origin, phase, failure, **details):
    lines = [failure]
    try:
        output.mkdir(parents=True, mode=0o700, exist_ok=True)
        result = output / "result.json"
        if phase == "runner" and result.is_file():
            try:
                observed = json.loads(result.read_bytes())
            except ValueError:
                observed = None
            if isinstance(observed, dict) and observed.get("status") == "failed":
                lines = list(failure_lines(profile, observed)) or lines
                return  # Keep the runner's original report.
            # Keep rejected observations for diagnosis, outside release intake.
            result.rename(output / "runner-result.json")
        report = {"kind": "daemon-comparison-" + phase, "status": "failed", "profile": profile,
                  "origin": origin, "failure": failure, **details}
        with result.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except FileExistsError:
        pass
    except OSError as error:
        print(f"{profile}: cannot retain failure in {output}: {error}", file=sys.stderr)
    finally:
        for line in lines:
            print_failure(profile, line)


def observation_rows(profile, case, row):
    if profile == "dht" and case == DHT_PEERS:
        field, required = "nodes", {"c", "rust"}
    elif profile == "resolver":
        # The standalone comparison runs both lookup types with --private-dns.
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


def peer_reviewer(profile, images):
    if profile == PEER_TCP:
        live = require_live_peer_tcp_case
    elif profile == Transport.UDP.profile:
        from peer_udp_result import require_live_peer_udp_case

        live = require_live_peer_udp_case
    else:
        return None
    return partial(live, images=images)


def require_comparison_result(output, profile, origin, returncode, *, retain_evidence=False):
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
    images = (RetainedLinuxImages(output) if retain_evidence
              and profile in {"dht", "gns", PEER_TCP, Transport.UDP.profile} else None)
    peer_replay = peer_reviewer(profile, images)
    blockers = set()
    for case, row in rows.items():
        if not isinstance(row, dict) or "failure" in row:
            raise ValueError(f"{case}: invalid comparison result")
        monitor_blocked = row.get("status") == "blocked" and (profile == PEERSTORE or peer_replay is not None)
        for participant, part in observation_rows(profile, case, row):
            if not isinstance(part, dict) or "failure" in part or part.get("cleanup_errors") != []:
                raise ValueError(f"{case}: missing or unsuccessful harness cleanup")
            checks = part.get("checks")
            if not isinstance(checks, list) or not checks or not all(
                    isinstance(check, dict) and check.get("passed") is True for check in checks):
                raise ValueError(f"{case}: missing or failed observations")
            if profile == "nat_test":
                if require_nat_test_result(output / case, case, part, checks, report):
                    blockers.add(NAT_EXIT_BLOCKER)
            elif contract.checks is not None:
                observed = {check["name"] for check in checks if isinstance(check.get("name"), str)}
                required = contract.checks[case, participant]
                if monitor_blocked:
                    if profile == PEERSTORE:
                        require_reference_manifest(output, report)
                        require_monitor_disconnect(output / case, case, part, report)
                    required = required - unavailable_checks("peerstore" if profile == PEERSTORE else "c-peerstore")
                    blockers.add(MONITOR_BLOCKER)
                if missing := required - observed:
                    raise ValueError(f"{case}/{participant}: missing {profile.upper()} observations {sorted(missing)}")
                if profile == "nat_auto":
                    require_nat_auto_result(output / case, case, part, observed)
                elif profile == "fs_directory_scanner":
                    require_fs_scan_result(output, case, part, report, retain_images=retain_evidence)
                elif profile == "dht" and case in DHT_SQLITE_CASES:
                    require_dht_sqlite_result(output / case, case, part, checks, report.get("participants"))
                elif profile == "gns" and case in GNS_PEER_CASES:
                    require_gns_peer_result(output / case, case, part, checks, report.get("participants"),
                                            images=images)
                elif profile == GNS_DELEGATION:
                    try:
                        require_gns_delegation_result(output / case, case, part, report, images=None)
                    except (AttributeError, IndexError, KeyError, TypeError) as error:
                        raise ValueError(f"{case}: malformed GNS delegation observation") from error
        if profile != "nat_test" and not monitor_blocked and (row.get("status") != "passed" or "blocker" in row):
            raise ValueError(f"{case}: unexpected outcome {row.get('status')!r}")
        if profile == "dht" and case == DHT_PEERS:
            require_dht_peer_result(output / case, row, report, images)
    if peer_replay is not None:
        peers = set()
        for case, row in rows.items():
            observed = peer_replay(output / case, case, row, report)
            if peers & observed:
                raise ValueError(f"{case}: reused original private peer identity")
            peers.update(observed)
    if blockers:
        if returncode == 1 and report.get("status") == "blocked" and report.get("blockers") == sorted(blockers):
            print(f"{profile}: upstream lifecycle blocked ({', '.join(sorted(blockers))})", flush=True)
            return
    elif returncode == 0 and report.get("status") == "passed" and "blockers" not in report:
        if profile in NAT_REGISTRATION_PROFILES:
            verify_nat_result(output, report, origin, profile=profile, require_images=retain_evidence)
        return
    raise ValueError(f"runner exited with status {returncode}, result={report.get('status')!r}")
