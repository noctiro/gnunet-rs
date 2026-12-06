"""Match the NAT-AUTO proposal verdict to the retained configuration snapshots."""
from pathlib import Path

from reference.build_reference import sha256


def snapshot(directory, snapshots, role):
    record = snapshots.get(role)
    name = record.get("path") if isinstance(record, dict) else None
    if not isinstance(name, str) or not name or Path(name).name != name or name in (".", ".."):
        raise ValueError(f"NAT-AUTO: missing retained configuration {role}")
    path = directory / name
    if path.is_symlink() or not path.is_file() or sha256(path) != record.get("sha256"):
        raise ValueError(f"NAT-AUTO: invalid retained configuration {role}")
    return record["sha256"]


def require_nat_auto_result(directory, case, row, checks):
    route = "nat-auto-section" if case == "Rust-to-C" else "explicit-nat-section"
    if row.get("client_route") != route:
        raise ValueError(f"{case}: incorrect NAT-AUTO client route")
    snapshots = row.get("configurations")
    if not isinstance(snapshots, dict):
        raise ValueError(f"{case}: missing NAT-AUTO configurations")
    snapshot(directory, snapshots, "service")
    initial = snapshot(directory, snapshots, "client_initial")
    if case == "Rust-to-C":
        if snapshot(directory, snapshots, "client_written") == initial:
            raise ValueError("Rust NAT-AUTO publication did not change the configuration")
        return

    snapshot(directory, snapshots, "client_upnp_enabled")
    phases = row.get("publication_observations")
    if not isinstance(phases, dict) or phases.keys() != {"preview", "publish"}:
        raise ValueError("C NAT-AUTO requires separate preview and publish observations")
    changes = ("configuration_changed", "configuration_replaced", "timestamps_changed")
    for phase, result in phases.items():
        if not isinstance(result, dict) or any(
                type(result.get(key)) is not bool for key in (*changes, "proposal_printed")):
            raise ValueError(f"C NAT-AUTO {phase}: missing configuration or display observation")
    if any(phases["preview"][key] for key in changes):
        raise ValueError("C NAT-AUTO preview changed the configuration")
    publish = phases["publish"]
    if publish.get("publication") == "published":
        if ("only-enable-upnp-changed" not in checks or not publish["configuration_changed"]
                or snapshot(directory, snapshots, "client_after_publish") == initial):
            raise ValueError("C NAT-AUTO publication lacks a verified configuration change")
    elif (publish.get("publication") != "not-published" or any(publish[key] for key in changes)
          or "client_after_publish" in snapshots or "only-enable-upnp-changed" in checks):
        raise ValueError("C NAT-AUTO publication outcome disagrees with the configuration")
