"""Run STATISTICS listener comparisons and check reviewed WATCH and storage evidence."""
import argparse
import json
from pathlib import Path
import os
import subprocess
import sys
from tempfile import TemporaryDirectory

from release_evidence import gate_command

TOOLS = Path(__file__).resolve().parents[2]
CONTRACTS = TOOLS / "external-contracts"
sys.path.insert(0, str(CONTRACTS))
import statistics_persistence as storage
import statistics_watch_initial as watch


def pending_slots(report, origins):
    slots = report["pending_evidence_slots"]
    if not isinstance(slots, list):
        raise ValueError("expected a list of pending release evidence slots")
    return [slot for slot in slots if slot["adapter"] in (watch.ADAPTER, storage.ADAPTER)
            and ("published" if "published_release" in slot else "pinned") in origins]


def collect_staged(args, references, staging):
    actors = {watch.FORWARD.rust_actor: args.rust_service, watch.REVERSE.rust_actor: args.rust_statistics}
    complete = True
    for name, path in actors.items():
        if path is None:
            print(f"Missing {name}; its STATISTICS captures cannot run", file=sys.stderr)
            complete = False

    def invoke(argv, **options):
        nonlocal complete
        status = subprocess.run(argv, cwd=TOOLS.parent, **options).returncode
        if status:
            print(f"{argv}: exit {status}", file=sys.stderr)
            complete = False
        return status == 0

    def capture(origin, reference, profile, direction, *flags, runner="statistics_daemons.py"):
        output = args.evidence_root / "gnunet-statistics-runs" / origin / profile / direction
        if invoke([sys.executable, "-B", TOOLS / "reference" / runner,
                   "--reference", reference, "--expect-origin", origin, "--output", output, *flags]):
            return output / "result.json"
        return None

    bundles = {}

    def assemble(origin, profile, direction, command):
        location = Path(f"statistics-{profile}-evidence") / origin / direction
        output = staging / location
        source = ["--reference-source", args.pinned[1]] if origin == "pinned" else []
        if invoke([sys.executable, "-B", *command, "--evidence-root", args.evidence_root,
                   *source, "--output", output]):
            bundles[output] = args.output / location

    for origin, reference in references.items():
        for direction, profile in watch.PROFILES.items():
            actor = actors[profile.rust_actor]
            if actor is not None:
                flag = "--" + profile.rust_actor.replace("_", "-")
                capture(origin, reference, "listeners", direction, flag, actor,
                        "--direction", direction, runner="statistics_runtime.py")
                result = capture(origin, reference, "watch", direction, flag, actor,
                                 "--watch-initial", direction, "--capture-linux-images")
                if result is not None:
                    assemble(origin, "watch", direction,
                             [CONTRACTS / "statistics_watch_receipt.py", "assemble", "--capture", direction,
                              result, args.rust_build / direction / "build-result.json"])
        if args.rust_service is not None:
            for direction in storage.DIRECTIONS:
                result = capture(origin, reference, "storage", direction, "--rust-service", args.rust_service,
                                 "--storage-interchange", direction)
                if result is not None:
                    assemble(origin, "storage", direction,
                             [CONTRACTS / "statistics_persistence_receipt.py",
                              "--rust-build", args.rust_build / watch.FORWARD.direction / "build-result.json",
                              "--run", result])

    source = args.pinned[1] if args.pinned else None
    env = os.environ.copy()
    env.pop("GNUNET_REFERENCE_SOURCE", None)
    report = args.output / "statistics-release-report.json"

    def check(bundles, stdout):
        return invoke(gate_command(bundles, reference_source=source), stdout=stdout, env=env)

    def report_on(bundles):
        with report.open("w", encoding="utf-8") as stream:
            return check(bundles, stream)

    approved = list(bundles)
    if not report_on(approved):
        # Keep the normal path to one gate evaluation. If it fails, retest
        # independently so a rejected bundle cannot hide accepted matches.
        if not approved:
            return False
        approved = [bundle for bundle in approved if check([bundle], subprocess.DEVNULL)]
        if not report_on(approved):
            return False

    pending = pending_slots(json.loads(report.read_text(encoding="utf-8")), references)
    if pending:
        print(f"Pending STATISTICS evidence slots: {pending}", file=sys.stderr)
    for bundle in approved:
        destination = bundles[bundle]
        if destination.exists() or destination.is_symlink():
            raise ValueError(f"evidence output already exists: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        bundle.rename(destination)
    return complete and not pending and bool(approved)


def collect(args, references):
    args.output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".statistics-evidence-", dir=args.output) as staging:
        return collect_staged(args, references, Path(staging))


def cli_path(value):
    # Children run in this checkout; relative inputs belong to the invoking directory.
    return Path(value).absolute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pinned", nargs=2, metavar=("RECEIPT", "CHECKOUT"), type=cli_path)
    parser.add_argument("--published", metavar="RECEIPT", type=cli_path)
    parser.add_argument("--evidence-root", type=cli_path, required=True)
    parser.add_argument("--rust-build", type=cli_path, required=True, help="parent of the directional build receipts")
    parser.add_argument("--rust-service", type=cli_path, help="successfully built native STATISTICS daemon")
    parser.add_argument("--rust-statistics", type=cli_path, help="successfully built native STATISTICS client")
    parser.add_argument("--output", type=cli_path, required=True)
    args = parser.parse_args()
    references = {}
    if args.pinned:
        references["pinned"] = args.pinned[0]
    if args.published:
        references["published"] = args.published
    if not references:
        parser.error("select at least one successfully built reference: --pinned or --published")
    try:
        return 0 if collect(args, references) else 1
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(f"STATISTICS evidence: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
