"""Capture Resolver interoperability and export gate-verified bundles."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys

from daemon_suite import RESOLVER_ROLES, ROOT, TOOLS, binary_for, owner, record_failure, workspace_targets
from release_evidence import EvidenceSlot, publish_bundle

CONTRACTS = TOOLS / "external-contracts"
sys.path.insert(0, str(CONTRACTS))
import resolver_forward_hosts as resolver
import resolver_reverse_ptr_evidence as reverse


@dataclass(frozen=True)
class CapturePlan:
    source: resolver.Capture
    run_directory: str
    flags: tuple[str, ...]

    @property
    def name(self):
        return self.source.name

    @property
    def bundle_directory(self):
        return f"resolver-{self.name}"

    def slot(self, direction: str) -> EvidenceSlot:
        return EvidenceSlot(self.source.adapter, self.source.profile, self.source.directions[direction].case, direction)


CAPTURES = (
    CapturePlan(resolver.HOSTS_CAPTURE, "gnunet-resolver-runs", ("--capture-forward-connections",)),
    CapturePlan(reverse.PTR_CAPTURE, "gnunet-resolver-reverse-ptr-runs",
                ("--private-dns", "--capture-reverse-connections")),
)


def actors(args, targets):
    found = {}
    for direction, role in RESOLVER_ROLES.items():
        target = binary_for("resolver", role)
        try:
            build = (args.rust_build / direction).resolve()
            actor = target.executable(target.log(args.build_logs), owner(targets, target).manifest).resolve(strict=True)
            if not actor.is_relative_to(build) or not (build / "build-result.json").is_file():
                raise ValueError("missing matching reviewed build")
            found[direction] = (f"--rust-{role}", actor)
        except (OSError, ValueError) as error:
            print(f"Resolver {direction}: {error}", file=sys.stderr)
    return found


def retain_failure(capture, destination, origin, direction, output):
    diagnostics = destination / "reports" / origin / direction
    logs = output / direction / capture.name
    for source in (output / "result.json", *logs.glob("*.stdout"), *logs.glob("*.stderr")):
        try:
            if source.is_file() and not source.is_symlink():
                target = diagnostics / source.relative_to(output)
                data = resolver.bounded(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        except (OSError, ValueError) as error:
            print(f"Resolver {capture.name} {origin} {direction}: cannot retain {source.name}: {error}",
                  file=sys.stderr)


def capture(args, profile, destination, origin, reference, direction, actor):
    output = args.evidence_root / profile.run_directory / origin / direction
    label = f"Resolver {profile.name} {origin} {direction}"
    if output.exists() or output.is_symlink():
        print(f"{label}: output already exists: {output}", file=sys.stderr)
        return None
    argv = ["sh", Path(__file__).with_name("with-private-network.sh").resolve(), "resolver",
            sys.executable, "-B", TOOLS / "reference" / "resolver_daemons.py",
            "--reference", reference, "--expect-origin", origin, "--output", output,
            *profile.flags, "--case", direction, *actor]
    try:
        subprocess.run(argv, cwd=ROOT, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = (f"exited with status {error.returncode}" if isinstance(error, subprocess.CalledProcessError)
                  else f"could not start: {error}")
        record_failure(output, "resolver", origin, "capture", f"{label} capture {detail}", direction=direction)
        retain_failure(profile, destination, origin, direction, output)
        return None
    return output / "result.json"


def publish(args, profile, destination, origin, direction, observation):
    reference_source = args.pinned[1] if origin == "pinned" else None
    assembler = [sys.executable, "-B", CONTRACTS / "resolver_forward_hosts_receipt.py", "assemble",
                 "--profile", profile.name, "--evidence-root", args.evidence_root,
                 "--rust-build", args.rust_build, "--run", observation]
    if reference_source is not None:
        assembler.extend(("--reference-source", reference_source))
    publish_bundle(assembler, destination, origin, reference_source, profile.slot(direction))


def collect(args, references):
    available = actors(args, workspace_targets())
    complete = available.keys() == RESOLVER_ROLES.keys()
    for profile in CAPTURES:
        destination = args.output / profile.bundle_directory
        try:
            (destination / "reports").mkdir(parents=True)
        except OSError as error:
            print(f"Resolver {profile.name}: {error}", file=sys.stderr)
            complete = False
            continue
        for origin, reference in references.items():
            for direction, actor in available.items():
                result = capture(args, profile, destination, origin, reference, direction, actor)
                if result is None:
                    complete = False
                    continue
                try:
                    publish(args, profile, destination, origin, direction, result)
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                    print(f"Resolver {profile.name} {origin} {direction}: {error}", file=sys.stderr)
                    retain_failure(profile, destination, origin, direction, result.parent)
                    complete = False
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    def path(value):
        return Path(value).absolute()

    parser.add_argument("--pinned", nargs=2, metavar=("RECEIPT", "CHECKOUT"), type=path)
    parser.add_argument("--published", metavar="RECEIPT", type=path)
    for name in ("evidence-root", "rust-build", "build-logs"):
        parser.add_argument("--" + name, type=path, required=True)
    parser.add_argument("--output", type=path, required=True, help="parent of the separate profile outputs")
    args = parser.parse_args()
    references = {}
    if args.pinned:
        references["pinned"] = args.pinned[0]
    if args.published:
        references["published"] = args.published
    if not references:
        parser.error("select a built reference: --pinned or --published")
    try:
        return 0 if collect(args, references) else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Resolver evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
