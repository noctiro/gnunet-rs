"""Publish reviewed comparison evidence and check downloaded release bundles."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from enum import Enum
import json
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

ROOT = TOOLS.parent
GATE = TOOLS / "external-contracts" / "release.py"
ORIGINS = {"pinned", "published"}
DIRECTIONS = {"C-to-Rust", "Rust-to-C"}
DAEMON_ARTIFACT = "daemon-release-evidence"
PUBLICATION_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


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
    """The reviewed operation a single bundle must establish."""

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
    output_name: str | None = None

    @property
    def directory(self):
        return self.output_name or self.adapter.removesuffix("-linux")

    def slot(self, direction: Direction) -> EvidenceSlot:
        return EvidenceSlot(self.adapter, self.profile, self.case, direction.name)

    @classmethod
    def for_comparison(cls, comparison, adapter, profile, case, directions=BOTH, *,
                       assembler=None, assembler_args=(), output_name=None):
        build = REVIEWED_BUILDS[comparison]
        return cls(adapter, profile, case, directions, comparison, build, assembler or build.receipt,
                   assembler_args, output_name)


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
            assembler_args=("--protocol", protocol), output_name=f"nat-test-{protocol}")
        for protocol in ("tcp", "udp")
    },
    **{
        f"{transport.profile}_ipv{family}": Publication.for_comparison(
            transport.profile, f"peer-{transport}-linux", f"{transport}-private-linux-ipv{family}-peer",
            case, assembler_args=("--family", str(family)), output_name=f"peer-{transport}-ipv{family}")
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
DAEMON_DIRECTORIES = {publication.directory for publication in PUBLICATIONS.values()}


def directories(root, accepts):
    return [require_directory(child, accepts) for child in sorted(root.iterdir())]


def require_directory(path, accepts):
    if not accepts(path.name) or path.is_symlink() or not path.is_dir():
        raise ValueError(f"unexpected release evidence directory: {path}")
    return path


def profile_bundles(root):
    origins = directories(root, ORIGINS.__contains__)
    if not origins:
        raise ValueError(f"empty release evidence profile: {root}")
    for origin in origins:
        directions = directories(origin, DIRECTIONS.__contains__)
        if not directions:
            raise ValueError(f"no release evidence directions under: {origin}")
        for bundle in directions:
            index = bundle / "index.json"
            if index.is_symlink() or not index.is_file():
                raise ValueError(f"missing regular release evidence index: {index}")
            yield bundle


def daemon_bundles(root):
    profiles = directories(root, DAEMON_DIRECTORIES.__contains__)
    if not profiles:
        raise ValueError(f"empty daemon release evidence artifact: {root}")
    for profile in profiles:
        yield from profile_bundles(profile)


def collect_bundles(root):
    """Accept an extracted artifact or the named directories of a workflow download."""
    if not root.exists() and not root.is_symlink():
        return []
    require_directory(root, lambda _: True)
    names = {child.name for child in root.iterdir()}
    if names & ORIGINS:
        return list(profile_bundles(root))
    if names & DAEMON_DIRECTORIES:
        return list(daemon_bundles(root))
    bundles = []
    for artifact in directories(root, lambda name: name.endswith("-release-evidence")):
        collect = daemon_bundles if artifact.name == DAEMON_ARTIFACT else profile_bundles
        bundles.extend(collect(artifact))
    return bundles


def gate_command(bundles, *, reference_source=None, strict=False, independent=False):
    argv = [sys.executable, "-B", GATE]
    if strict:
        argv.append("--strict")
    if independent:
        argv.append("--independent-bundles")
    if reference_source is not None:
        argv.extend(("--reference-source", reference_source))
    if bundles:
        for bundle in bundles:
            argv.extend(("--evidence-bundle", bundle))
    else:
        argv.append("--no-evidence")
    return argv


def check_published_slot(report, origin, slot: EvidenceSlot):
    (verified,) = report["verified_evidence_slots"]
    expected = asdict(slot)
    if origin == "published":
        # The canonical gate has checked the release version against the pinned catalog.
        expected["published_release"] = verified.get("published_release")
    if (verified != expected or report["integrity_checked_receipts"] != 1
            or report["reference_source_checked"] is not (origin == "pinned")):
        raise ValueError(f"release gate did not verify {slot.profile} {slot.case} {origin} {slot.direction}")


def publication_env():
    env = os.environ.copy()
    env.pop("GNUNET_REFERENCE_SOURCE", None)
    return env


@dataclass(frozen=True)
class StagedBundle:
    root: Path
    bundles: Path
    reports: Path
    slot: EvidenceSlot


@contextmanager
def stage_bundle(assembler, output, env):
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=output) as staging:
        bundle = Path(staging) / "bundle"
        subprocess.run([*assembler, "--output", bundle], cwd=ROOT, env=env, check=True)
        yield bundle


def verify_staged(staged, reference_source, env):
    roots = [bundle.root for bundle in staged]
    output = subprocess.run(gate_command(roots, reference_source=reference_source, independent=True),
                            cwd=ROOT, env=env, stdout=subprocess.PIPE, check=True).stdout
    results = json.loads(output)
    if [row["bundle"] for row in results] != [str(root) for root in roots]:
        raise ValueError("release gate did not return results for the staged bundles in order")
    return results


def publish_checked(bundle, origin, result):
    if "error" in result:
        raise ValueError(result["error"])
    report = result["report"]
    report_path = bundle.reports / f"{origin}-{bundle.slot.direction}.json"
    with report_path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True)
        stream.write("\n")
    check_published_slot(report, origin, bundle.slot)
    destination = bundle.bundles / origin / bundle.slot.direction
    if destination.exists() or destination.is_symlink():
        raise ValueError(f"release evidence destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    bundle.root.rename(destination)


def publish_bundle(assembler, output, origin, reference_source, slot: EvidenceSlot):
    env = publication_env()
    with stage_bundle(assembler, output, env) as root:
        bundle = StagedBundle(root, output / "bundles", output / "reports", slot)
        (result,) = verify_staged([bundle], reference_source, env)
        publish_checked(bundle, origin, result)


def publish_evidence(args, origins):
    evidence_root = Path(os.path.commonpath([args.comparisons, args.build_logs, args.reference_root]))
    if evidence_root == Path(evidence_root.anchor):
        raise ValueError("Rust and official inputs need a common evidence directory")
    env = publication_env()
    with ExitStack() as staging:
        staged, complete = stage_publications(args, evidence_root, origins, env, staging)
        for origin, bundles in staged.items():
            if not bundles:
                continue
            try:
                results = verify_staged(bundles, origins[origin], env)
            except PUBLICATION_ERRORS as error:
                print(f"{origin} release evidence: {error}", file=sys.stderr)
                complete = False
                continue
            for bundle, result in zip(bundles, results, strict=True):
                try:
                    publish_checked(bundle, origin, result)
                except PUBLICATION_ERRORS as error:
                    print(f"{bundle.bundles.name} {origin} {bundle.slot.direction}: {error}", file=sys.stderr)
                    complete = False
    return int(not complete)


def stage_publications(args, evidence_root, origins, env, staging):
    staged = {origin: [] for origin in origins}
    complete = True
    for profile in dict.fromkeys(args.profile or PUBLICATIONS):
        spec = PUBLICATIONS[profile]
        reports = args.output / "reports" / spec.directory
        bundles = args.output / "bundles" / spec.directory
        try:
            reports.mkdir(parents=True)
        except OSError as error:
            print(f"{spec.directory}: {error}", file=sys.stderr)
            complete = False
            continue
        for origin, source in origins.items():
            run = args.comparisons / spec.comparison / origin / "result.json"
            assembler = [sys.executable, "-B", GATE.with_name(spec.assembler + ".py"), "assemble",
                         "--evidence-root", evidence_root, "--run", run,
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
                    root = staging.enter_context(stage_bundle(command, args.output, env))
                    staged[origin].append(StagedBundle(root, bundles, reports, spec.slot(direction)))
                except PUBLICATION_ERRORS as error:
                    print(f"{spec.directory} {origin} {direction.name}: {error}", file=sys.stderr)
                    complete = False
    return staged, complete


def publish_main(argv):
    parser = argparse.ArgumentParser(description="Export checked bundles from existing daemon comparisons.")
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
        return publish_evidence(args, origins)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Release evidence: {error}", file=sys.stderr)
        return 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["publish"]:
        return publish_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--downloads", required=True, type=Path)
    parser.add_argument("--reference-source", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        bundles = collect_bundles(args.downloads)
        return subprocess.run(gate_command(bundles, reference_source=args.reference_source, strict=True)).returncode
    except (OSError, ValueError) as error:
        print(f"Release evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
