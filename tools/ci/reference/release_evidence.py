"""Record daemon comparison results for the release checker."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TOOLS))
from reference.daemon_compare.gns_local_contract import PROFILE as GNS_LOCAL
from reference.daemon_compare.nat_contract import IPV6_PROFILE as NAT_IPV6
from reference.daemon_compare.nat_contract import PROFILE as NAT
from reference.daemon_compare.peer_topology import Transport
from rust_evidence import PROFILES as REVIEWED_BUILDS, Profile

CONTRACTS = TOOLS / "external-contracts"
sys.path.insert(0, str(CONTRACTS))
from release import (LOCAL_INPUT_ROOT, LOCAL_RESULT_ENV, load_json, local_result_name, receipt_origin, regular)

ROOT = TOOLS.parent
GATE = CONTRACTS / "release.py"
RESULT_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


class StatisticsActor(Enum):
    SERVICE = "service"
    CLIENT = "client"


@dataclass(frozen=True)
class Direction:
    name: str
    statistics: StatisticsActor | None = None


C_TO_RUST = Direction("C-to-Rust")
RUST_TO_C = Direction("Rust-to-C")
WITH_STATISTICS_SERVICE = Direction("C-to-Rust", StatisticsActor.SERVICE)
WITH_STATISTICS_CLIENT = Direction("Rust-to-C", StatisticsActor.CLIENT)
BOTH = (C_TO_RUST, RUST_TO_C)


@dataclass(frozen=True)
class EvidenceSlot:
    """The reviewed operation a comparison must establish."""

    adapter: str
    profile: str
    case: str
    direction: str


@dataclass(frozen=True)
class Publication:
    adapter: str
    profile: str
    case: str
    directions: tuple[Direction, ...]
    comparison: str
    build: Profile
    assembler: str
    assembler_args: tuple[str, ...] = ()

    def slot(self, direction: Direction) -> EvidenceSlot:
        return EvidenceSlot(self.adapter, self.profile, self.case, direction.name)

    @classmethod
    def for_comparison(cls, comparison, adapter, profile, case, directions=BOTH, *,
                       assembler=None, assembler_args=()):
        build = REVIEWED_BUILDS[comparison]
        return cls(adapter, profile, case, directions, comparison, build, assembler or build.receipt,
                   assembler_args)


PUBLICATIONS = {
    "arm": Publication.for_comparison(
        "arm", "arm-explicit-lifecycle-linux", "arm-private-unix-explicit-lifecycle",
        "arm.explicit-lifecycle:case:1", (WITH_STATISTICS_SERVICE, RUST_TO_C)),
    "arm_activation": Publication.for_comparison(
        "arm_activation", "arm-activation-linux", "arm-private-unix-on-demand",
        "startup.service-activation:case:1", (WITH_STATISTICS_SERVICE, WITH_STATISTICS_CLIENT)),
    "fs_directory_scanner": Publication.for_comparison(
        "fs_directory_scanner", "fs-directory-scanner-linux", "fs-private-linux-directory-scanner",
        "fs.directory-scanner:case:1", (C_TO_RUST,)),
    "fs_metadata": Publication.for_comparison(
        "fs_metadata", "fs-publication-metadata-linux", "fs-private-linux-publication-metadata",
        "fs.publication-metadata:case:1", (RUST_TO_C,)),
    "core": Publication.for_comparison(
        "core", "core-local-self-linux", "core-private-unix-local-self",
        "core.init-loopback:case:2"),
    "datastore": Publication.for_comparison(
        "datastore", "datastore-sqlite-backup-linux", "datastore-private-unix-sqlite",
        "datastore.record-backup:case:1"),
    "dht": Publication.for_comparison(
        "dht", "dht-sqlite-temporary-linux", "dht-private-linux-sqlite-temporary",
        "dht.sqlite-temporary-restart:case:1"),
    "dht_memory": Publication.for_comparison(
        "dht", "dht-sqlite-memory-linux", "dht-private-linux-sqlite-memory",
        "dht.sqlite-memory-restart:case:1", assembler_args=("--cache-mode", "memory")),
    "dht_peer": Publication.for_comparison(
        "dht", "dht-ipv4-peer-linux", "dht-private-linux-ipv4-peer",
        "dht.direct-ipv4-peer-restart:case:1", assembler="dht_peer_receipt"),
    GNS_LOCAL: Publication.for_comparison(
        GNS_LOCAL, "gns-local-lookup-linux", "gns-private-unix-local-lookup",
        "gns.local-private-address-lookup:case:1", (WITH_STATISTICS_SERVICE, RUST_TO_C)),
    # Both peer topologies run the original Rust STATISTICS service.
    "gns_peer": Publication(
        "gns-direct-ipv4-dht-linux", "gns-private-ipv4-direct-dht",
        "gns.direct-ipv4-public-record-lookup:case:1",
        (WITH_STATISTICS_SERVICE, Direction("Rust-to-C", StatisticsActor.SERVICE)),
        "gns", REVIEWED_BUILDS[GNS_LOCAL], "gns_peer_receipt"),
    "namecache": Publication.for_comparison(
        "namecache", "namecache-sqlite-recovery-linux", "namecache-private-unix-sqlite",
        "namecache.sqlite-recovery:case:1"),
    "namestore": Publication.for_comparison(
        "namestore", "namestore-sqlite-recovery-linux", "namestore-private-unix-sqlite",
        "namestore.private-records-recovery:case:1"),
    NAT: Publication.for_comparison(
        NAT, "nat-manual-ipv4-linux", "nat-private-unix-manual-ipv4",
        "nat.manual-ipv4-registration:case:1"),
    NAT_IPV6: Publication(
        "nat-manual-ipv6-linux", "nat-private-unix-manual-ipv6",
        "nat.manual-ipv6-registration:case:1", BOTH, NAT_IPV6, REVIEWED_BUILDS[NAT],
        REVIEWED_BUILDS[NAT].receipt, ("--comparison-profile", NAT_IPV6)),
    **{
        f"nat_test_{protocol}": Publication.for_comparison(
            "nat_test", "nat-test-direct-linux", f"nat-test-private-linux-ipv4-{protocol}",
            f"nat-test.direct-reachability:case:{protocol}", (RUST_TO_C,),
            assembler_args=("--protocol", protocol))
        for protocol in ("tcp", "udp")
    },
    **{
        f"{transport.profile}_ipv{family}": Publication.for_comparison(
            transport.profile, f"peer-{transport}-linux", f"{transport}-private-linux-ipv{family}-peer",
            case, assembler_args=("--family", str(family)))
        for transport, case in ((Transport.TCP, "tcp.handshake-stream:case:1"),
                                (Transport.UDP, "communicator.udp:case:1"))
        for family in (4, 6)
    },
    "peerstore": Publication.for_comparison(
        "peerstore", "peerstore-sqlite-recovery-linux", "peerstore-private-unix-sqlite",
        "peerstore.store-monitor-recovery:case:1"),
    "pils": Publication.for_comparison(
        "pils", "pils-operations-linux", "pils-private-unix-operations", "pils.key-operations:case:1"),
}


def record_result(command, output, slot, origin, *, evidence_root):
    """Run one assembler and publish its receipt only for the requested slot."""
    filename = local_result_name(slot.case, slot.profile, slot.direction, origin)
    root = str(evidence_root.resolve())
    output.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("GNUNET_REFERENCE_SOURCE", None)
    env[LOCAL_RESULT_ENV] = "1"
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        path = Path(directory) / "receipt.json"
        subprocess.run([*command, "--evidence-root", root, "--output", path], cwd=ROOT, env=env, check=True)
        receipt = load_json(regular(path.parent, path.name))
        if (receipt["requirement"], receipt["profile"], receipt["direction"], receipt["adapter"],
                receipt_origin(receipt)) != (slot.case, slot.profile, slot.direction, slot.adapter, origin):
            raise ValueError(f"assembler returned the wrong result for {filename}")

        output.mkdir(exist_ok=True)
        root_path = output / LOCAL_INPUT_ROOT
        try:
            with root_path.open("x") as stream:
                stream.write(root)
        except FileExistsError:
            if regular(output, LOCAL_INPUT_ROOT).read_text() != root:
                raise ValueError(f"comparison inputs use a different root: {output}")
        destination = output / filename
        if destination.exists() or destination.is_symlink():
            raise ValueError(f"duplicate comparison result: {destination}")
        path.rename(destination)


def record_daemon_results(args, origins):
    evidence_root = Path(os.path.commonpath([args.comparisons, args.build_logs, args.reference_root]))
    if evidence_root == Path(evidence_root.anchor):
        raise ValueError("Rust and official inputs need a common evidence directory")
    complete = True
    missing = set()
    for profile in dict.fromkeys(args.profile or PUBLICATIONS):
        spec = PUBLICATIONS[profile]
        for origin, source in origins.items():
            run = args.comparisons / spec.comparison / origin / "result.json"
            if not run.is_file():
                if run not in missing:
                    print(f"{spec.comparison} {origin}: missing comparison result: {run}", file=sys.stderr)
                    missing.add(run)
                complete = False
                continue
            assembler = [sys.executable, "-B", CONTRACTS / (spec.assembler + ".py"), "assemble", "--run", run,
                         "--rust-build", spec.build.build_path(args.build_logs), *spec.assembler_args]
            if source is not None:
                assembler.extend(("--reference-source", source))
            for direction in spec.directions:
                command = [*assembler]
                if len(spec.directions) > 1:
                    command.extend(("--direction", direction.name))
                try:
                    if direction.statistics is not None:
                        statistics_build = (args.statistics_build if direction.statistics is StatisticsActor.SERVICE
                                            else args.statistics_client_build)
                        if statistics_build is None:
                            raise ValueError(f"the original native STATISTICS {direction.statistics.value} build "
                                             "receipt is required")
                        command.extend(("--rust-statistics-build", statistics_build))
                    record_result(command, args.output, spec.slot(direction), origin, evidence_root=evidence_root)
                except RESULT_ERRORS as error:
                    print(f"{spec.profile} {origin} {direction.name}: {error}", file=sys.stderr)
                    complete = False
    return int(not complete)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    def path(value):
        return Path(value).resolve()

    parser.add_argument("--pinned", metavar="CHECKOUT", type=path)
    parser.add_argument("--published", action="store_true")
    parser.add_argument("--profile", choices=PUBLICATIONS, action="append",
                        help="select a profile (default: all registered profiles)")
    parser.add_argument("--statistics-build", type=path,
                        help="original native STATISTICS service build receipt")
    parser.add_argument("--statistics-client-build", type=path,
                        help="original native STATISTICS client build receipt")
    for name in ("comparisons", "build-logs", "reference-root", "output"):
        parser.add_argument("--" + name, type=path, required=True)
    args = parser.parse_args(argv)
    origins = {}
    if args.pinned is not None:
        origins["pinned"] = args.pinned
    if args.published:
        origins["published"] = None
    if not origins:
        parser.error("select --pinned, --published, or both")
    try:
        return record_daemon_results(args, origins)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Release evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
