#!/usr/bin/env python3
"""Compare Rust bandwidth accounting with the pinned and signed GNUnet C builds."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import subprocess

from build_api_probe import ApiProbe
from build_reference import save
from daemon_compare.inputs import ReferenceBuild, verify_digests
from reference.layout import UTIL_LIBRARY


HERE = Path(__file__).resolve()
PROBE = ApiProbe("statistics", "bandwidth_probe", HERE.with_name("bandwidth_probe.c"),
                 HERE, (UTIL_LIBRARY,), record_generated_header=True)


def run(executable, directory, env=None):
    with (directory / "stdout.log").open("wb") as out, (directory / "stderr.log").open("wb") as err:
        subprocess.run([executable], stdout=out, stderr=err, env=env, check=True, timeout=15)
    return (directory / "stdout.log").read_bytes()


def compare(rust, pinned, published, output):
    output.mkdir(parents=True, mode=0o700)
    report = {"schema": 1, "status": "failed", "comparisons": {}}
    try:
        rust_directory = output / "rust"
        rust_directory.mkdir()
        rust_hash = hashlib.sha256(rust.read_bytes()).hexdigest()
        expected = run(rust, rust_directory)
        verify_digests({rust: rust_hash})
        if not expected or not expected.endswith(b"\n"):
            raise ValueError("invalid Rust probe output")
        report.update(rust_sha256=rust_hash, stdout_sha256=hashlib.sha256(expected).hexdigest(),
                      lines=len(expected.splitlines()))
        for origin, receipt in (("pinned", pinned), ("published", published)):
            reference = ReferenceBuild.load(receipt, PROBE.profile, expected_origin=origin)
            directory = output / origin
            PROBE.build(reference, directory)
            program, digests = PROBE.load_build(reference, directory / "build-result.json")
            verify_digests(digests)
            observed = run(program, directory, reference.environment)
            verify_digests(digests)
            if not (reference.receipt_unchanged() and reference.source_unchanged()
                    and reference.artifacts_unchanged()):
                raise ValueError(f"{origin} reference changed during the run")
            report["comparisons"][origin] = {
                "match": observed == expected, "reference": reference.receipt_identity(),
            }
        if not all(row["match"] for row in report["comparisons"].values()):
            raise ValueError(f"bandwidth outputs disagree; see {output}")
        report["status"] = "passed"
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        save(output / "result.json", report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("rust", "pinned", "published", "output"):
        parser.add_argument(f"--{argument}", required=True, type=Path)
    args = parser.parse_args()
    try:
        compare(*(getattr(args, name).resolve() for name in ("rust", "pinned", "published", "output")))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
