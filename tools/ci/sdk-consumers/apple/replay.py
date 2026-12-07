"""Check downloaded Apple SDK evidence against the original CI summary digests."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess

from artifacts import EvidenceFiles, file_sha256
from ci_profiles import NODE_ARCHIVE, WATCH_ARCHIVE, link_profiles, read_profiles
from receipt import checkout_state, consumer_receipt, receipt_bytes, verify_link_coverage, verify_run_coverage
from runtime_evidence import verify_runtime_evidence


ARTIFACT_PREFIX = "apple-sdk-consumer-evidence-"
ARCHIVE_BYTES = 2 << 30
DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")


JOBS = read_profiles()


def summary_digests(pairs):
    digests = {}
    for job, digest in pairs:
        if job in digests or job not in JOBS or not DIGEST.fullmatch(digest):
            raise ValueError(f"Expected one original CI summary SHA-256 for job {job!r}")
        digests[job] = digest
    if missing := JOBS.keys() - digests.keys():
        raise ValueError(f"Missing original CI summary SHA-256 for: {', '.join(sorted(missing))}")
    return digests


def archive_digest(archive, name):
    if archive.name != name:
        raise ValueError(f"Expected the original {name} archive, found {archive.name}")
    digest, size = file_sha256(archive, ARCHIVE_BYTES)
    if not size:
        raise ValueError(f"Apple SDK archive is empty: {archive}")
    return digest


def verify_downloads(downloads, revision, node_archive, watch_archive, digest_pairs):
    if not REVISION.fullmatch(revision):
        raise ValueError("Expected the full lowercase candidate Git revision")
    checkout_revision, clean = checkout_state()
    if checkout_revision != revision:
        raise ValueError(f"Apple SDK evidence replay must use the candidate checkout ({revision}); HEAD is {checkout_revision}")
    if not clean:
        raise ValueError("Apple SDK evidence replay requires a clean candidate checkout")
    digests = summary_digests(digest_pairs)
    root = EvidenceFiles(downloads)
    downloaded = {path.name.removeprefix(ARTIFACT_PREFIX): path
                  for path, directory in root.children(Path())
                  if directory and path.name.startswith(ARTIFACT_PREFIX)}
    if downloaded.keys() != JOBS.keys():
        missing = ", ".join(sorted(JOBS.keys() - downloaded.keys())) or "none"
        unexpected = ", ".join(sorted(downloaded.keys() - JOBS.keys())) or "none"
        raise ValueError(f"Apple SDK evidence directories differ from CI jobs (missing: {missing}; unexpected: {unexpected})")
    archives = {
        NODE_ARCHIVE: (node_archive, archive_digest(node_archive, NODE_ARCHIVE)),
        WATCH_ARCHIVE: (watch_archive, archive_digest(watch_archive, WATCH_ARCHIVE)),
    }
    profiles, watch = link_profiles()
    for name, job in JOBS.items():
        try:
            directory = root.directory(downloaded[name])
            original = EvidenceFiles(directory).read(Path("consumer.json"))
            if hashlib.sha256(original).hexdigest() != digests[name]:
                raise ValueError("Consumer receipt does not match the original CI summary SHA-256")
            archive, digest = archives[job.archive]
            receipt = consumer_receipt(directory, archive, digest, revision, True)
            verify_link_coverage(receipt, job.link_keys(profiles, watch))
            verify_run_coverage(
                receipt, simulator=not job.native_arch, native_arch=job.native_arch,
                use_simulator_overrides=False,
            )
            if receipt_bytes(receipt) != original:
                raise ValueError("Consumer receipt does not match the candidate, archive or retained evidence")
            verify_runtime_evidence(directory, receipt)
        except (KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
            raise ValueError(f"{name}: {error}") from error
    return {name: digest for name, (_, digest) in archives.items()}


def main():
    def digest_pair(value):
        job, _, digest = value.partition("=")
        if job not in JOBS or not DIGEST.fullmatch(digest):
            raise argparse.ArgumentTypeError("expected a known JOB=SHA256")
        return job, digest

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--downloads", required=True, type=Path, help="directory of extracted consumer artifacts")
    parser.add_argument("--revision", required=True, help="full candidate Git revision")
    parser.add_argument("--node-archive", required=True, type=Path)
    parser.add_argument("--gns-archive", required=True, type=Path)
    parser.add_argument("--receipt-sha256", action="append", required=True, type=digest_pair, metavar="JOB=SHA256",
                        help="one independently recorded digest from each original CI job summary")
    args = parser.parse_args()
    try:
        archives = verify_downloads(
            args.downloads, args.revision, args.node_archive, args.gns_archive, args.receipt_sha256,
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified {len(JOBS)} Apple SDK consumer receipts for {args.revision}")
    for name, digest in archives.items():
        print(f"{digest}  {name}")


if __name__ == "__main__":
    main()
