"""Run Resolver comparisons, with optional release result assembly."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys

from release_evidence import CONTRACTS, RESULT_ERRORS, ROOT, TOOLS, EvidenceSlot, record_result
from results import record_failure

import resolver_forward_hosts as resolver
from resolver_forward_hosts_receipt import RECEIPT_ERRORS, load_actor
import resolver_reverse_ptr_evidence as reverse


@dataclass(frozen=True)
class CapturePlan:
    source: resolver.Capture
    run_directory: str
    flags: tuple[str, ...]

    @property
    def name(self):
        return self.source.name

    def slot(self, direction: str) -> EvidenceSlot:
        return EvidenceSlot(self.source.adapter, self.source.profile, self.source.directions[direction].case, direction)


RESOLVER_RUNS = "gnunet-resolver-runs"
CAPTURES = (
    CapturePlan(resolver.HOSTS_CAPTURE, RESOLVER_RUNS, ("--capture-forward-connections",)),
    CapturePlan(reverse.PTR_CAPTURE, "gnunet-resolver-reverse-ptr-runs",
                ("--private-dns", "--capture-reverse-connections")),
)


def actors(root, *, release_record):
    found = {}
    for direction, profile in resolver.PROFILES.items():
        try:
            found[direction] = ("--" + profile.rust_actor.replace("_", "-"),
                                load_actor(root, profile, release_record=release_record))
        except RECEIPT_ERRORS as error:
            print(f"Resolver {direction}: {error}", file=sys.stderr)
    return found


def compare(output, label, origin, reference, direction, actor, flags):
    if output.exists() or output.is_symlink():
        print(f"{label}: output already exists: {output}", file=sys.stderr)
        return None
    argv = ["sh", Path(__file__).with_name("with-private-network.sh").resolve(), "resolver",
            sys.executable, "-B", TOOLS / "reference" / "resolver_daemons.py",
            "--reference", reference, "--expect-origin", origin, "--output", output,
            *flags, "--case", direction, *actor]
    try:
        subprocess.run(argv, cwd=ROOT, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = (f"exited with status {error.returncode}" if isinstance(error, subprocess.CalledProcessError)
                  else f"could not start: {error}")
        record_failure(output, "resolver", origin, "capture", f"{label} capture {detail}", direction=direction)
        return None
    return output / "result.json"


def assemble_command(args, profile, observation, reference_source):
    assembler = [sys.executable, "-B", CONTRACTS / "resolver_forward_hosts_receipt.py", "assemble",
                 "--profile", profile.name, "--rust-build", args.rust_build, "--run", observation]
    if reference_source is not None:
        assembler.extend(("--reference-source", reference_source))
    return assembler


def collect_origin(args, origin, reference, available):
    if args.output is None:
        results = [compare(args.evidence_root / RESOLVER_RUNS / origin / direction,
                           f"Resolver {origin} {direction}", origin, reference, direction, actor,
                           ("--private-dns",)) for direction, actor in available.items()]
        return all(result is not None for result in results)

    reference_source = args.pinned[1] if origin == "pinned" else None
    complete = True
    for profile in CAPTURES:
        for direction, actor in available.items():
            output = args.evidence_root / profile.run_directory / origin / direction
            result = compare(output, f"Resolver {profile.name} {origin} {direction}", origin, reference,
                             direction, actor, profile.flags)
            if result is None:
                complete = False
                continue
            try:
                command = assemble_command(args, profile, result, reference_source)
                record_result(command, args.output, profile.slot(direction), origin, evidence_root=args.evidence_root)
            except RESULT_ERRORS as error:
                print(f"Resolver {profile.name} {origin} {direction}: {error}", file=sys.stderr)
                complete = False
    return complete


def collect(args, references):
    available = actors(args.rust_build, release_record=args.output is not None)
    complete = available.keys() == resolver.PROFILES.keys()
    for origin, reference in references.items():
        if not collect_origin(args, origin, reference, available):
            complete = False
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    def path(value):
        return Path(value).absolute()

    parser.add_argument("--pinned", nargs=2, metavar=("RECEIPT", "CHECKOUT"), type=path)
    parser.add_argument("--published", metavar="RECEIPT", type=path)
    for name in ("evidence-root", "rust-build"):
        parser.add_argument("--" + name, type=path, required=True)
    parser.add_argument("--output", type=path, help="assemble release results in this directory")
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
    except RESULT_ERRORS as error:
        print(f"Resolver evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
