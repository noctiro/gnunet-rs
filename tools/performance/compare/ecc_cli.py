#!/usr/bin/env python3
"""Compare public key derivation through the installed GNUnet ECC commands."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TOOLS / "reference"), str(TOOLS)]

from cli import commands, exact_stdout, measure
from daemon_compare.base32 import encode
from daemon_compare.processes import Harness, private_environment
from execution import recording
from reporting import command_work_comparison, order


COMMAND = "gnunet-ecc"
MAX_KEYS = 4096
# RFC 8032 §7.1 TEST 1, 2, 3, 1024 and SHA(abc). These public test vectors
# make both the fixture and its witness independent of the programs under test.
VECTORS = tuple((bytes.fromhex(seed), bytes.fromhex(public)) for seed, public in (
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
    ("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"),
))


def fixture(keys):
    """Return concatenated raw32 seeds and the exact line-oriented stdout."""
    if type(keys) is not int or not 1 <= keys <= MAX_KEYS:
        raise ValueError(f"ECC workload requires between 1 and {MAX_KEYS} keys")
    seeds, public_keys = zip(*VECTORS, strict=True)
    cycles, remainder = divmod(keys, len(seeds))
    public_lines = tuple(encode(public) + b"\n" for public in public_keys)
    return (b"".join(seeds) * cycles + b"".join(seeds[:remainder]),
            b"".join(public_lines) * cycles + b"".join(public_lines[:remainder]))


def witness(content):
    return {"bytes": len(content), "sha256": sha256(content).hexdigest()}


def run(args):
    output = args.output.absolute()
    settings = {name: getattr(args, name) for name in ("keys", "trials", "runs", "warmup", "timeout")}
    report = {"schema": 2, "profile_id": "ecc", "profile": f"ecc public keys ({args.keys:,} seeds)",
              "settings": settings, "trials": []}
    with recording(output, report) as bind:
        actors = bind(args.reference, "ecc",
                      targets={"rust_tool": ("bin", COMMAND, f"apps/{COMMAND}/Cargo.toml")},
                      receipts={"rust_tool": args.rust_tool_build},
                      extra={"hyperfine": args.hyperfine.resolve(strict=True)})
        source = output / "seeds.bin"
        seeds, expected = fixture(args.keys)
        with source.open("xb") as stream:
            stream.write(seeds)
        source.chmod(0o400)
        report["fixture"] = {"generator": "rfc8032-section-7.1-cyclic-v1",
                             "key_file": {"path": source.name, **witness(seeds)},
                             "stdout": witness(expected)}
        programs = {side: actors.programs[f"{side}_tool"] for side in ("c", "rust")}
        with tempfile.TemporaryDirectory(prefix="gn-ecc-") as scratch:
            runtime = Path(scratch).resolve()
            environment = private_environment(runtime, empty_path=True)
            environment.update(dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(runtime)))
            with Harness(output, environment, report=report) as harness:
                verify_stdout = exact_stdout(expected)
                for trial in range(args.trials):
                    groups = commands(programs, ("-p", source), actors.reference.environment, order(trial))
                    report["trials"].append(measure(
                        harness, actors.programs["hyperfine"], groups, verify_stdout,
                        output=output / f"trial-{trial}-hyperfine.json",
                        runs=args.runs, warmup=args.warmup, timeout=args.timeout))
                harness.check("seed-file-unchanged", exact_stdout(seeds)(source))
        report["comparison"] = command_work_comparison(report["trials"], args.keys,
                                                       "verified_public_keys_per_second")
    return int(report["status"] != "passed")


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "rust-tool-build", "hyperfine", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--keys", type=int, default=1024, help="number of raw32 seeds per invocation")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--runs", type=int, default=8)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=90, help="seconds per trial")
    args = parser.parse_args(argv)
    for name, minimum, maximum in (("keys", 1, MAX_KEYS), ("trials", 1, 12), ("runs", 2, 200),
                                    ("warmup", 0, 30), ("timeout", 1, 300)):
        if not minimum <= getattr(args, name) <= maximum:
            parser.error(f"--{name} must be between {minimum} and {maximum}")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
