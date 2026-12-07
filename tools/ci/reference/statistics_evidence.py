"""Run STATISTICS comparisons, with optional release result assembly."""
import argparse
from pathlib import Path
import subprocess
import sys

from release_evidence import CONTRACTS, RESULT_ERRORS, TOOLS, EvidenceSlot, record_result

import statistics_persistence as storage
import statistics_watch_initial as watch


def collect_origin(args, origin, reference, actors):
    source = args.pinned[1] if origin == "pinned" else None
    complete = True
    image_flags = ("--capture-linux-images",) if args.output is not None else ()

    def capture(profile, direction, *flags, runner="statistics_daemons.py"):
        nonlocal complete
        output = args.evidence_root / "gnunet-statistics-runs" / origin / profile / direction
        command = [sys.executable, "-B", TOOLS / "reference" / runner,
                   "--reference", reference, "--expect-origin", origin, "--output", output, *flags]
        try:
            subprocess.run(command, cwd=TOOLS.parent, check=True)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"STATISTICS {profile} {origin} {direction}: {error}", file=sys.stderr)
            complete = False
            return None
        return output / "result.json"

    def assemble(profile, slot, assembler, *flags):
        nonlocal complete
        command = [sys.executable, "-B", CONTRACTS / assembler, *flags]
        if source is not None:
            command.extend(("--reference-source", source))
        try:
            record_result(command, args.output, slot, origin, evidence_root=args.evidence_root)
        except RESULT_ERRORS as error:
            print(f"STATISTICS {profile} {origin} {slot.direction}: {error}", file=sys.stderr)
            complete = False

    for direction, profile in watch.PROFILES.items():
        actor = actors[profile.rust_actor]
        if actor is None:
            continue
        flag = "--" + profile.rust_actor.replace("_", "-")
        capture("listeners", direction, flag, actor, "--direction", direction, runner="statistics_runtime.py")
        result = capture("watch", direction, flag, actor, "--watch-initial", direction, *image_flags)
        if result is not None and args.output is not None:
            slot = EvidenceSlot(watch.ADAPTER, profile.profile, profile.case, direction)
            assemble("watch", slot, "statistics_watch_receipt.py", "assemble", "--capture", direction,
                     result, args.rust_build / direction / "build-result.json")

    if args.rust_service is not None:
        for direction in storage.DIRECTIONS:
            result = capture("storage", direction, "--rust-service", args.rust_service,
                             "--storage-interchange", direction, *image_flags)
            if result is not None and args.output is not None:
                slot = EvidenceSlot(storage.ADAPTER, storage.PROFILE, storage.case(direction), direction)
                assemble("storage", slot, "statistics_persistence_receipt.py",
                         "--rust-build", args.rust_build / watch.FORWARD.direction / "build-result.json", "--run", result)

    return complete


def collect(args, references):
    actors = {watch.FORWARD.rust_actor: args.rust_service, watch.REVERSE.rust_actor: args.rust_statistics}
    complete = True
    for name, path in actors.items():
        if path is None:
            print(f"Missing {name}; its STATISTICS captures cannot run", file=sys.stderr)
            complete = False
    for origin, reference in references.items():
        if not collect_origin(args, origin, reference, actors):
            complete = False
    return complete


def cli_path(value):
    # Children run in this checkout; relative inputs belong to the invoking directory.
    return Path(value).absolute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pinned", nargs=2, metavar=("RECEIPT", "CHECKOUT"), type=cli_path)
    parser.add_argument("--published", metavar="RECEIPT", type=cli_path)
    parser.add_argument("--evidence-root", type=cli_path, required=True)
    parser.add_argument("--rust-build", type=cli_path, help="parent of the directional release build receipts")
    parser.add_argument("--rust-service", type=cli_path, help="successfully built native STATISTICS daemon")
    parser.add_argument("--rust-statistics", type=cli_path, help="successfully built native STATISTICS client")
    parser.add_argument("--output", type=cli_path, help="assemble release results in this directory")
    args = parser.parse_args()
    if (args.output is None) != (args.rust_build is None):
        parser.error("release result assembly requires both --output and --rust-build")
    references = {}
    if args.pinned:
        references["pinned"] = args.pinned[0]
    if args.published:
        references["published"] = args.published
    if not references:
        parser.error("select at least one successfully built reference: --pinned or --published")
    try:
        return 0 if collect(args, references) else 1
    except RESULT_ERRORS as error:
        print(f"STATISTICS evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
