"""Build native participants and compare each official daemon profile in CI."""
import argparse
from importlib import import_module
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import NamedTuple

TOOLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TOOLS))
from reference.build_reference import BUILD_ORIGINS, sha256
from reference.build_targets import OPTIONAL_ACTORS
from reference.daemon_compare.arm_activation_contract import COMPARISON as ARM_ACTIVATION
from reference.daemon_compare.fs_metadata_contract import (
    PROFILE as FS_METADATA_PROFILE, RUST_CLI_FEATURES as FS_CLI_FEATURES, RUST_TARGETS as FS_RUST_TARGETS,
)
from reference.daemon_compare.fs_scan_contract import HELPER as FS_SCANNER_HELPER
from reference.daemon_compare.gns_delegation_contract import PROFILE as GNS_DELEGATION
from reference.daemon_compare.gns_local_contract import (
    PROFILE as GNS_LOCAL, RUST_BUILD_TARGETS as GNS_LOCAL_BINARIES, RUST_LOG_TARGETS as GNS_LOCAL_TARGETS,
)
from reference.daemon_compare.namecache_contract import (
    PROFILE as NAMECACHE_PROFILE, RUST_TARGETS as NAMECACHE_RUST_TARGETS,
)
from reference.daemon_compare.namestore_contract import (
    PROFILE as NAMESTORE_PROFILE, RUST_CLI_FEATURES as NAMESTORE_CLI_FEATURES,
    RUST_TARGETS as NAMESTORE_RUST_TARGETS,
)
from reference.daemon_compare.nat_contract import FIXTURES as NAT_REGISTRATIONS
from reference.daemon_compare.nat_test_contract import RUST_TARGETS as NAT_TEST_RUST_TARGETS
from reference.daemon_compare.peer_topology import RUST_TARGETS as PEER_TARGETS, Transport
from reference.daemon_compare.peerstore_contract import (
    PROFILE as PEERSTORE_PROFILE, RUST_TARGETS as PEERSTORE_RUST_TARGETS,
)
from reference.daemon_compare.profiles import PROFILES
from rust_build.artifacts import CargoArtifacts
from rust_evidence import PROFILES as REVIEWED_BUILDS, NativeBuildSession, Receipt, file_ref
from results import require_comparison_result

ROOT = TOOLS.parent
GNS_LOCAL_PROFILES = {GNS_LOCAL, GNS_DELEGATION}
PEER_PROFILES = {transport.profile for transport in Transport}
PRIVATE_NETWORK = {"resolver": ("--private-dns",), "dht": (), "gns": (), **dict.fromkeys(GNS_LOCAL_PROFILES, ()),
                   "nat_test": (), "dns_caller": (), **dict.fromkeys(PEER_PROFILES, ())}
CALLER_SERVICES = {"dns_caller": "gnunet-service-dns", "secretsharing_caller": "gnunet-service-secretsharing"}
LINUX_IMAGE_PROFILES = {"arm", ARM_ACTIVATION, "core", "datastore", "dht", *GNS_LOCAL_PROFILES, NAMECACHE_PROFILE,
                        NAMESTORE_PROFILE, *NAT_REGISTRATIONS, "nat_test", PEERSTORE_PROFILE, "pils"}
BUILD_LOG_PREFIX = dict.fromkeys(LINUX_IMAGE_PROFILES | {FS_METADATA_PROFILE} | PEER_PROFILES, "--rust-") | {"core": "--"}
CAPTURE_FLAGS = dict.fromkeys(LINUX_IMAGE_PROFILES, "--capture-linux-images") | {
    "fs_directory_scanner": "--capture-images",
}
RESOLVER_ROLES = {"C-to-Rust": "service", "Rust-to-C": "client"}


class Target(NamedTuple):
    kind: str
    name: str

    def log(self, directory):
        return directory / f"{self.kind}-{self.name}.jsonl"

    def executable(self, log, manifest):
        return CargoArtifacts(log.read_bytes()).isolated_executable(self.kind, self.name, manifest)


class Owner(NamedTuple):
    package: str
    manifest: Path
    features: tuple[str, ...]


def named_targets(actors):
    return {Target(kind, program): role for role, (kind, program, _) in actors.items()}


FS_SCANNER_TARGET = Target("bin", FS_SCANNER_HELPER)
FS_METADATA_TARGETS = {Target("bin", program): actor for actor, (program, _) in FS_RUST_TARGETS.items()}
NAMESTORE_TARGETS = named_targets(NAMESTORE_RUST_TARGETS)
CUSTOM_TARGETS = {
    FS_METADATA_PROFILE: FS_METADATA_TARGETS,
    **dict.fromkeys(GNS_LOCAL_PROFILES, named_targets(GNS_LOCAL_TARGETS)),
    NAMECACHE_PROFILE: named_targets(NAMECACHE_RUST_TARGETS),
    NAMESTORE_PROFILE: NAMESTORE_TARGETS,
    "nat_test": named_targets(NAT_TEST_RUST_TARGETS),
    **dict.fromkeys(PEER_PROFILES, named_targets(PEER_TARGETS)),
    PEERSTORE_PROFILE: named_targets(PEERSTORE_RUST_TARGETS),
}
ISOLATED_FEATURES = (
    {target: (FS_CLI_FEATURES[actor],) if actor in FS_CLI_FEATURES else ()
     for target, actor in FS_METADATA_TARGETS.items()},
    {target: (NAMESTORE_CLI_FEATURES[actor],) if actor in NAMESTORE_CLI_FEATURES else ()
     for target, actor in NAMESTORE_TARGETS.items()},
    {Target("bin", binary.program): binary.features for binary in GNS_LOCAL_BINARIES.values()},
)


def binary_for(profile, role):
    return Target("bin", Path(OPTIONAL_ACTORS[profile].executables[role].build_path).name)


def resolver_targets():
    return {binary_for("resolver", role): direction for direction, role in RESOLVER_ROLES.items()}


def roles(profile):
    if custom := CUSTOM_TARGETS.get(profile):
        return {"--" + actor.replace("_", "-"): target for target, actor in custom.items()}
    profile = PROFILES[profile].reference_profile or profile
    if profile == "pils":
        return {"--rust-client": Target("example", "pils-client"), "--rust-service": binary_for(profile, "service"),
                "--rust-identity": binary_for(profile, "identity")}
    if profile == "core":
        return {"--rust-client": Target("example", "native-core-probe"),
                "--rust-service": binary_for(profile, "service")}
    if profile == "fs_directory_scanner":
        return {"--rust-helper": FS_SCANNER_TARGET}
    if profile in CALLER_SERVICES:
        return {"--rust-service": Target("bin", CALLER_SERVICES[profile])}
    # Normal Rust programs have the same public names as the official actors.
    actors = {f"--rust-{role}": binary_for(profile, role) for role in OPTIONAL_ACTORS[profile].executables}
    if profile in ("arm", "gns"):
        actors["--rust-helper"] = Target("bin", "gnunet-arm-spawn-helper")
    return actors


def workspace_targets():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT))
    members = set(metadata["workspace_members"])
    targets = {}
    for package in metadata["packages"]:
        if package["id"] in members:
            for target in package["targets"]:
                if target["kind"] in (["bin"], ["example"]):
                    key = Target(target["kind"][0], target["name"])
                    targets.setdefault(key, []).append(Owner(package["name"], Path(package["manifest_path"]),
                                                             tuple(target.get("required-features", ()))))
    return targets


def owner(targets, target):
    matches = targets.get(target, ())
    if len(matches) != 1:
        raise ValueError(f"expected one workspace {target.kind} named {target.name}, found {len(matches)}")
    return matches[0]


def check_recorded_file(record, original, staged):
    if (not isinstance(record, dict) or record.get("path") != str(original)
            or original.is_symlink()):
        raise ValueError(f"wrong original Resolver build input: {original}")
    if record.get("sha256") != sha256(staged):
        raise ValueError(f"Resolver build input changed: {original}")


def stage_reviewed_resolver(directory, direction, target, package, log, *, compile_actor=False):
    build = directory / direction
    result = None
    if compile_actor:
        if build.exists() or build.is_symlink():
            raise ValueError(f"reviewed Resolver build output already exists: {build}")
        builder = TOOLS / "external-contracts" / "resolver_forward_hosts_receipt.py"
        result = subprocess.run([sys.executable, "-B", builder, "build-rust", direction, "--output", directory],
                                cwd=ROOT, stdout=subprocess.PIPE, text=True)
    if build.is_symlink():
        raise ValueError(f"expected a private Resolver build directory: {build}")
    original = build / "cargo.jsonl"
    if result is not None:
        if original.is_file() and not original.is_symlink():
            with original.open("rb") as source, log.open("xb") as messages:
                shutil.copyfileobj(source, messages)
        result.check_returncode()
    elif not log.is_file() or log.is_symlink():
        raise ValueError(f"no successful prior comparison artifact for {target.name}")
    receipt = build / "build-result.json"
    if receipt.is_symlink():
        raise ValueError(f"expected an original Resolver build receipt: {receipt}")
    record = json.loads(receipt.read_bytes())
    if not isinstance(record, dict) or type(record.get("exit_code")) is not int or record["exit_code"] != 0:
        raise ValueError(f"expected a successful initial Resolver build: {receipt}")
    if result is None:
        check_recorded_file(record.get("cargo_log"), original, original)
    check_recorded_file(record.get("cargo_log"), original, log)
    executable = target.executable(log, package.manifest)
    if not executable.resolve(strict=True).is_relative_to(build / "target"):
        raise ValueError(f"reviewed Resolver executable is outside its directional build: {executable}")
    check_recorded_file(record.get("binary"), executable, executable)
    if result is not None and (not result.stdout.strip()
                               or Path(result.stdout.strip()).resolve(strict=True) != executable):
        raise ValueError(f"reviewed Resolver build did not return its {target.name} executable")


def build_targets(logs, selected, build_target, *, reused=(), on_built=None):
    # Preserve failure logs without leaving an older success in the consumer path.
    logs.mkdir(parents=True, exist_ok=True)
    for target in selected:
        if target in reused:
            continue
        log = target.log(logs)
        log.unlink(missing_ok=True)
        log.with_suffix(".incomplete.jsonl").unlink(missing_ok=True)
    try:
        targets = workspace_targets()
    except (OSError, ValueError, subprocess.SubprocessError):
        for target in reused:
            target.log(logs).unlink(missing_ok=True)
        raise
    failed = False
    for target in selected:
        log = target.log(logs)
        incomplete = log.with_suffix(".incomplete.jsonl")
        reusing = target in reused
        try:
            record = build_target(target, owner(targets, target), log if reusing else incomplete)
            if not reusing:
                incomplete.rename(log)
            if on_built is not None and record is not None:
                on_built(log, record)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            if reusing:
                log.unlink(missing_ok=True)
            print(f"{target.name}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


def build_resolver(args):
    directory, directions = args.resolver_build.resolve(), resolver_targets()

    def build_target(target, package, log):
        stage_reviewed_resolver(directory, directions[target], target, package, log, compile_actor=True)

    return build_targets(args.build_logs, sorted(directions), build_target)


def reviewed_source_state(spec):
    # Broad comparison builds need the release catalog only when recording evidence.
    for directory in ("reference", "external-contracts"):
        path = str(TOOLS / directory)
        if path not in sys.path:
            sys.path.insert(0, path)
    from reference.daemon_compare.inputs import source_revision

    try:
        return source_revision(), import_module(spec.receipt).profile_inputs()
    except KeyError as error:
        raise ValueError(f"incomplete reviewed catalog entry for {spec.directory}: {error}") from error


def compile_target(command, target, package, log, **options):
    with log.open("xb") as messages:
        subprocess.run(command, cwd=ROOT, stdout=messages, check=True, **options)
    return target.executable(log, package.manifest)


def build(args):
    profiles = args.profiles or PROFILES
    if outside := set(args.reviewed_builds).difference(profiles):
        raise ValueError("recorded build profiles not selected by --profile: " + ", ".join(sorted(outside)))
    selected = {target for profile in profiles for target in roles(profile).values()}
    target_dir = args.target_dir.resolve()
    logs = args.build_logs.resolve()
    reuse = args.reuse_resolver_build.resolve() if args.reuse_resolver_build is not None else None
    directions = {target: direction for target, direction in resolver_targets().items() if target in selected}
    # A Cargo target has one build command in this suite. Each receipt
    # independently binds the records for the roles it consumes.
    receipts = []
    reviewed = set()
    records = {}
    evidence_failed = False
    evidence_errors = (OSError, ValueError, subprocess.SubprocessError)

    def refuse(profile, error):
        nonlocal evidence_failed
        evidence_failed = True
        print(f"{profile}: {error}", file=sys.stderr)

    for profile in dict.fromkeys(args.reviewed_builds):
        spec = REVIEWED_BUILDS[profile]
        actors = {flag.removeprefix("--").replace("-", "_"): target for flag, target in roles(profile).items()}
        try:
            receipt = Receipt(spec, logs, actors)
            source = reviewed_source_state(spec)
        except evidence_errors as error:
            refuse(spec.directory, error)
            continue
        receipts.append((receipt, source))
        reviewed.update(actors.values())

    session = None
    if receipts:
        try:
            session = NativeBuildSession.capture(ROOT)
        except evidence_errors as error:
            refuse("reviewed Rust builds", error)

    def build_target(target, package, log):
        if reuse is not None and target in directions:
            stage_reviewed_resolver(reuse, directions[target], target, package, log)
            return
        command = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                   "--target-dir", str(target_dir), "-p", package.package, "--" + target.kind, target.name]
        required = {features[target] for features in ISOLATED_FEATURES if target in features}
        if required:
            if required != {package.features}:
                raise ValueError(f"reviewed features changed for {target.name}: {package.features}")
            if package.features:
                command.append("--no-default-features")
        if package.features:
            command.extend(("--features", ",".join(package.features)))
        if session is not None and target in reviewed:
            binary = compile_target(command, target, package, log, env=session.env)
            return target, session.actor(command, binary, target_dir)
        compile_target(command, target, package, log)

    def record_build(log, record):
        target, actor = record
        records[target] = dict(actor, cargo_log=file_ref(log))

    result = build_targets(logs, sorted(selected), build_target,
                           reused=directions if reuse is not None else (), on_built=record_build)
    if session is not None:
        for receipt, source in receipts:
            if missing := set(receipt.roles.values()).difference(records):
                refuse(receipt.spec.directory, "missing native build records: " +
                       ", ".join(f"{target.kind} {target.name}" for target in sorted(missing)))
                continue
            try:
                if reviewed_source_state(receipt.spec) != source:
                    raise ValueError("reviewed inputs changed during the Rust build")
                session.check_lockfile(ROOT)
                receipt.write(session, source, records)
            except evidence_errors as error:
                refuse(receipt.spec.directory, error)
    return int(bool(result) or evidence_failed)


def record_failure(output, profile, origin, phase, failure, **details):
    print(f"{profile}: {failure}", file=sys.stderr)
    try:
        output.mkdir(parents=True, mode=0o700, exist_ok=True)
        # A runner may already have reported the precise failing observation.
        try:
            stream = (output / "result.json").open("x", encoding="utf-8")
        except FileExistsError:
            return
        with stream:
            json.dump({"kind": "daemon-comparison-" + phase, "status": "failed", "profile": profile,
                       "origin": origin, "failure": failure, **details}, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except OSError as error:
        print(f"{profile}: cannot retain failure in {output}: {error}", file=sys.stderr)


def compare(args, targets):
    failed = False
    profiles = args.profiles or (profile for profile in PROFILES
                                 if profile not in GNS_LOCAL_PROFILES or args.qualify_gns_local)
    for profile in dict.fromkeys(profiles):
        contract = PROFILES[profile]
        output = args.output / profile / args.origin
        if output.exists() or output.is_symlink():
            print(f"{profile}: comparison output already exists: {output}", file=sys.stderr)
            failed = True
            continue
        try:
            actors = []
            build_log_prefix = BUILD_LOG_PREFIX.get(profile)
            capture_gns_peer = profile == "gns" and args.capture_gns_peer
            if capture_gns_peer:
                build_log_prefix = "--rust-"
            for flag, target in roles(profile).items():
                log = target.log(args.build_logs).resolve()
                actors.extend((flag, target.executable(log, owner(targets, target).manifest)))
                if build_log_prefix is not None:
                    actors.extend((build_log_prefix + flag.removeprefix("--rust-") + "-build-log", log))
            if profile in {"arm", ARM_ACTIVATION, "gns", *GNS_LOCAL_PROFILES}:
                if not args.rust_statistics:
                    raise ValueError(f"{profile} requires the native STATISTICS service from its evidence build")
                actors.extend(("--rust-statistics", args.rust_statistics))
            if profile == ARM_ACTIVATION:
                if not args.rust_statistics_client:
                    raise ValueError("ARM activation requires the native STATISTICS client from its evidence build")
                actors.extend(("--rust-statistics-client", args.rust_statistics_client))
            if profile in GNS_LOCAL_PROFILES:
                if args.rust_statistics_watch_build is None:
                    raise ValueError("local GNS qualification requires the original STATISTICS WATCH service build receipt")
                actors.extend(("--rust-statistics-watch-build", args.rust_statistics_watch_build))
            if capture_gns_peer:
                if args.rust_statistics_watch_build is None:
                    raise ValueError("peer GNS capture requires the original STATISTICS WATCH service build receipt")
                actors.extend(("--capture-peer-linux-images",
                               "--rust-native-build", REVIEWED_BUILDS[GNS_LOCAL].build_path(args.build_logs),
                               "--rust-statistics-watch-build", args.rust_statistics_watch_build))
        except (OSError, ValueError) as error:
            record_failure(output, profile, args.origin, "inputs", str(error))
            failed = True
            continue
        command = [sys.executable, "-B", TOOLS / "reference" / contract.runner,
                   "--reference", args.reference, "--expect-origin", args.origin,
                   "--output", output, *contract.arguments, *actors]
        if capture := CAPTURE_FLAGS.get(profile):
            command.append(capture)
        if profile in PRIVATE_NETWORK:
            command = ["sh", Path(__file__).with_name("with-private-network.sh"), profile, *command, *PRIVATE_NETWORK[profile]]
        try:
            result = subprocess.run(command)
        except OSError as error:
            record_failure(output, profile, args.origin, "launch", f"{type(error).__name__}: {error}")
            failed = True
        else:
            try:
                require_comparison_result(output, profile, args.origin, result.returncode,
                                          require_gns_peer_attribution=capture_gns_peer)
            except (OSError, ValueError) as error:
                record_failure(output, profile, args.origin, "runner", str(error), exit_code=result.returncode)
                failed = True
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("--target-dir", type=Path, required=True)
    builder.add_argument("--reuse-resolver-build", type=Path, help="reuse previously recorded directional Resolver builds")
    builder.add_argument("--record-build", action="append", default=[], choices=REVIEWED_BUILDS,
                         dest="reviewed_builds", help="retain the native Rust build for a reviewed profile")
    resolver = commands.add_parser("build-resolver", help="build only the normal directional Resolver participants")
    resolver.add_argument("--resolver-build", type=Path, required=True, help="parent of the new directional build receipts")
    runner = commands.add_parser("compare")
    runner.add_argument("--origin", choices=BUILD_ORIGINS, required=True)
    runner.add_argument("--reference", type=Path, required=True)
    runner.add_argument("--rust-statistics", help="native STATISTICS service for ARM and GNS profiles")
    runner.add_argument("--rust-statistics-client")
    runner.add_argument("--rust-statistics-watch-build", type=Path,
                        help="original C-to-Rust WATCH build receipt reused by GNS evidence")
    runner.add_argument("--capture-gns-peer", action="store_true",
                        help="retain Rust build logs and daemon images for the direct GNS peer cases")
    runner.add_argument("--output", type=Path, required=True)
    for command in (builder, resolver, runner):
        command.add_argument("--build-logs", required=True, type=Path, help="Directory of per-target Cargo JSON logs")
    builder.add_argument("--profile", action="append", dest="profiles", choices=PROFILES,
                         help="select a build profile; default: all profiles")
    selection = runner.add_mutually_exclusive_group()
    selection.add_argument("--profile", action="append", dest="profiles", choices=PROFILES,
                           help="run only the selected comparison profile")
    selection.add_argument("--qualify-gns-local", action="store_true",
                           help="capture local GNS address lookup and delegation separately")
    builder.set_defaults(run=build)
    resolver.set_defaults(run=build_resolver)
    runner.set_defaults(run=lambda args: compare(args, workspace_targets()))
    args = parser.parse_args()
    if {contract.reference_profile or name for name, contract in PROFILES.items()} != OPTIONAL_ACTORS.keys():
        parser.error("the CI runners must cover every optional reference build profile")
    try:
        return args.run(args)
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
