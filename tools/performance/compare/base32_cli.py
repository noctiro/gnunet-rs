#!/usr/bin/env python3
"""Compare the installed GNUnet Base32 tools on identical binary input."""

import argparse
from dataclasses import dataclass
from hashlib import sha256, shake_256
from pathlib import Path
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from cli import commands, measure
from daemon_compare.base32 import encode
from daemon_compare.processes import Harness, private_environment
from execution import recording
from reporting import command_work_comparison, order


COMMAND = "gnunet-base32"
MODES = ("encode", "decode")
MAX_BYTES = 8 << 20
FIXTURE_ID = "gnunet-base32-benchmark-v1"
# Each non-final chunk must contain complete Base32 groups.
FIXTURE_CHUNK = 5 * (64 << 10)


@dataclass(frozen=True)
class Content:
    size: int
    sha256: str

    def matches(self, path):
        if path.stat().st_size != self.size:
            return False
        with path.open("rb") as stream:
            digest = sha256()
            remaining = self.size
            while remaining:
                data = stream.read(min(remaining, FIXTURE_CHUNK))
                if not data:
                    return False
                remaining -= len(data)
                digest.update(data)
            return not stream.read(1) and digest.hexdigest() == self.sha256

    def report(self):
        return {"bytes": self.size, "sha256": self.sha256}


def fixture(path, size, mode):
    """Retain the actual stdin and independently compute the exact stdout witness."""
    if type(size) is not int or not 1 <= size <= MAX_BYTES or mode not in MODES:
        raise ValueError("invalid Base32 workload")
    binary, text = sha256(), sha256()
    with path.open("xb") as stream:
        for offset in range(0, size, FIXTURE_CHUNK):
            seed = FIXTURE_ID.encode("ascii") + offset.to_bytes(8, "big")
            data = shake_256(seed).digest(min(size - offset, FIXTURE_CHUNK))
            encoded = encode(data)
            binary.update(data)
            text.update(encoded)
            stream.write(data if mode == "encode" else encoded)
    path.chmod(0o400)
    shapes = Content(size, binary.hexdigest()), Content((size * 8 + 4) // 5, text.hexdigest())
    return shapes if mode == "encode" else shapes[::-1]


def discard_verified_stdout(output, rows, paths):
    # The fixture witness and each command's digest already describe these bytes.
    for row in rows:
        path = output / row["stdout"]
        if path in paths:
            path.unlink()
            del row["stdout"]


def run(args):
    output = args.output.absolute()
    settings = {name: getattr(args, name) for name in ("mode", "bytes", "trials", "runs", "warmup", "timeout")}
    report = {"schema": 2, "profile": f"base32-{args.mode} ({args.bytes:,} bytes)",
              "settings": settings, "trials": []}
    verified_stdout = set()
    with recording(output, report,
                   on_success=lambda: discard_verified_stdout(output, report["commands"], verified_stdout)) as bind:
        actors = bind(args.reference, "base32",
                      targets={"rust_tool": ("bin", COMMAND, f"apps/{COMMAND}/Cargo.toml")},
                      receipts={"rust_tool": args.rust_tool_build},
                      extra={"hyperfine": args.hyperfine.resolve(strict=True)})
        source = output / "input.bin"
        original, expected = fixture(source, args.bytes, args.mode)
        report["fixture"] = {"generator": FIXTURE_ID, "stdin": {"path": source.name, **original.report()},
                             "stdout": expected.report()}
        programs = {side: actors.programs[f"{side}_tool"] for side in ("c", "rust")}
        flags = ("--decode",) if args.mode == "decode" else ()
        with tempfile.TemporaryDirectory(prefix="gn-base32-") as scratch:
            runtime = Path(scratch).resolve()
            environment = private_environment(runtime, empty_path=True)
            environment.update(dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(runtime)))
            with Harness(output, environment, report=report) as harness:
                for trial in range(args.trials):
                    pair = commands(programs, flags, actors.reference.environment, order(trial))
                    report["trials"].append(measure(
                        harness, actors.programs["hyperfine"], pair, expected.matches, stdin=source,
                        output=output / f"trial-{trial}-hyperfine.json",
                        runs=args.runs, warmup=args.warmup, timeout=args.timeout,
                        on_verified_stdout=verified_stdout.add))
                harness.check("fixture-unchanged", original.matches(source))
        report["comparison"] = command_work_comparison(report["trials"], args.bytes,
                                                       "verified_payload_bytes_per_second")
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-tool-build", "hyperfine", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--bytes", type=int, default=(1 << 20) + 1, help="raw payload bytes before Base32 encoding")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--runs", type=int, default=8)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=90, help="seconds per trial")
    args = parser.parse_args(argv)
    for name, minimum, maximum in (("bytes", 1, MAX_BYTES), ("trials", 1, 12), ("runs", 2, 200),
                                    ("warmup", 0, 30), ("timeout", 1, 300)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name} must be between {minimum} and {maximum}")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
