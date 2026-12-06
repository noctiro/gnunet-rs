#!/usr/bin/env python3
"""Compare the installed C and Rust FS publish commands on offline CHK encoding."""
import argparse
from dataclasses import dataclass
from hashlib import sha512, shake_256
import os
from pathlib import Path
import platform
import re
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from build_reference import sha256
from cli import commands, measure
from daemon_compare.base32 import GNUNET_BASE32, encode as encode_base32
from daemon_compare.processes import Harness, private_environment
from execution import recording
from reporting import command_work_comparison, order


PROFILE = "fs_scan_benchmark"
MAX_BYTES = 8 << 20
DATA_BLOCK_BYTES = 32 << 10
FIXTURE_CHUNK_BYTES = 256 << 10
FIXTURE_ID = "gnunet-fs-content-v1"
PUBLISH = "gnunet-publish"
PRIORITY, ANONYMITY, REPLICATION = 365, 1, 1
FULL_INSERT_FLAGS = ("-D", "-n", "-a", str(ANONYMITY), "-p", str(PRIORITY), "-r", str(REPLICATION))
# A SHA-512 field has 102 complete digits and one zero-padded two-bit digit.
CHK_HASH = rb"[" + GNUNET_BASE32 + rb"]{102}[08GR]"
CHK = re.compile(rb"gnunet://fs/chk/(" + CHK_HASH + rb")\.(" + CHK_HASH + rb")\.([0-9]+)")


def create_fixture(path, size):
    """Write ordinary non-sparse bytes with distinct leaves and a reproducible digest."""
    if type(size) is not int or not 1 <= size <= MAX_BYTES:
        raise ValueError(f"bytes must be between 1 and {MAX_BYTES}")
    with path.open("xb") as stream:
        for offset in range(0, size, FIXTURE_CHUNK_BYTES):
            seed = FIXTURE_ID.encode("ascii") + offset.to_bytes(8, "big")
            stream.write(shake_256(seed).digest(min(size - offset, FIXTURE_CHUNK_BYTES)))
    path.chmod(0o400)
    return sha256(path)


def single_block_key(path):
    """Independently verify the key field when the CHK root is a data block."""
    with path.open("rb") as stream:
        content = stream.read(DATA_BLOCK_BYTES + 1)
    if len(content) > DATA_BLOCK_BYTES:
        return None
    return encode_base32(sha512(content).digest())


@dataclass(frozen=True)
class Source:
    path: Path
    size: int
    digest: str
    single_block_key: bytes | None

    @classmethod
    def create(cls, path, size):
        return cls(path, size, create_fixture(path, size), single_block_key(path))

    def verify(self):
        if sha256(self.path) != self.digest:
            raise ValueError("FS fixture changed")


def publication_uri(stream, path, size, expected_key):
    prefix = b"Publishing `" + os.fsencode(path) + b"' done.\nURI is `"
    suffix = b"'.\n"
    # Bound the entire transcript. Reject a second result, an unrecognized
    # completion line, a different input path and a noncanonical CHK.
    output = stream.read(len(prefix) + 256)
    if not output.startswith(prefix) or not output.endswith(suffix) or stream.read(1):
        raise ValueError("publish did not complete exactly one CHK for the input file")
    uri = output[len(prefix):-len(suffix)]
    checked = CHK.fullmatch(uri)
    if checked is None or checked[3] != str(size).encode("ascii"):
        raise ValueError("publish did not return a canonical CHK for the input size")
    if expected_key is not None and checked[1] != expected_key:
        raise ValueError("publish CHK key did not match the single-block input hash")
    return uri.decode("ascii")


def compare(trials, size):
    return command_work_comparison(trials, size, "verified_payload_bytes_per_second")


def run(args):
    output = args.output.absolute()
    report = {"schema": 2, "profile": f"fs-content ({args.bytes:,} bytes)", "platform": platform.platform(),
              "logical_cpus": os.cpu_count(), "settings": {"bytes": args.bytes, "trials": args.trials,
                                                           "runs": args.runs, "warmup": args.warmup,
                                                           "timeout": args.timeout}, "trials": []}
    with recording(output, report) as bind:
        actors = bind(args.reference, PROFILE,
                      targets={"rust_publish": ("bin", PUBLISH, "apps/gnunet-cli/Cargo.toml")},
                      receipts={"rust_publish": args.rust_publish_build},
                      extra={"hyperfine": args.hyperfine.resolve(strict=True)})
        with tempfile.TemporaryDirectory(prefix="gn-content-") as scratch:
            runtime = Path(scratch).resolve()
            source = Source.create(runtime / "content.bin", args.bytes)
            fixture = report["fixture"] = {"generator": FIXTURE_ID, "bytes": source.size, "sha256": source.digest}
            conf = runtime / "publish.conf"
            conf.write_text("# Offline FS publish simulation\n", encoding="ascii")
            programs = {side: actors.programs[f"{side}_publish"] for side in ("c", "rust")}
            # C's default indexed simulation hashes the whole file before the
            # tree encoder. Request full insertion in simulation on both sides.
            argv = ["-c", str(conf), "-s", "-D", "-n", str(source.path)]

            def verify(path):
                with path.open("rb") as stream:
                    actual = publication_uri(stream, source.path, source.size, source.single_block_key)
                return actual == fixture.setdefault("chk_uri", actual)

            with Harness(output, private_environment(runtime, empty_path=True), report=report) as harness:
                report["configuration"] = harness.record_configuration(conf, copy_to=output / conf.name)
                for trial in range(args.trials):
                    pair = commands(programs, argv, actors.reference.environment, order(trial))
                    report["trials"].append(measure(harness, actors.programs["hyperfine"], pair, verify,
                                                    output=output / f"trial-{trial}-hyperfine.json",
                                                    runs=args.runs, warmup=args.warmup, timeout=args.timeout))
                harness.check("configuration-unchanged", harness.configurations_unchanged())
                source.verify()
        report["comparison"] = compare(report["trials"], args.bytes)
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="official C build-result.json")
    parser.add_argument("--rust-publish-build", type=Path, required=True, help="Rust gnunet-publish build_actor.py receipt")
    parser.add_argument("--hyperfine", type=Path, required=True, help="Hyperfine executable")
    parser.add_argument("--output", type=Path, required=True, help="new result directory")
    parser.add_argument("--bytes", type=int, default=(4 << 20) + 1, help=f"input size, at most {MAX_BYTES} bytes")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--runs", type=int, default=12)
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
