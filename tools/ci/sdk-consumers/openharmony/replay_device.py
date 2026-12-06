#!/usr/bin/env python3
"""Replay retained OpenHarmony qualification evidence without an SDK or device."""

import argparse
from pathlib import Path
import stat
import subprocess
from zipfile import BadZipFile

from device_evidence import DEVICE_KIND, DEVICE_RECEIPT, DEVICE_SCHEMA, device_receipt, valid_target
from hap import check_hap_file, verify_haps
from provenance import REVISION, canonical, checkout_revision, read_receipt, sha256, validate_consumer


def replay(consumer_receipt, unsigned, signed, directory, revision, ci_sha256, device_sha256):
    if not REVISION.fullmatch(revision) or checkout_revision() != revision:
        raise ValueError("OpenHarmony replay requires a clean checkout of the candidate revision")
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError(f"Expected an OpenHarmony device evidence directory: {directory}")
    record = read_receipt(directory / DEVICE_RECEIPT, device_sha256, "Device")
    if (record.get("schema") != DEVICE_SCHEMA or record.get("kind") != DEVICE_KIND
            or record.get("source_revision") != revision
            or record.get("consumer_receipt_sha256") != ci_sha256 or not valid_target(record.get("device"))):
        raise ValueError("Device receipt does not match the candidate and CI receipt with raw HiLog evidence")

    for hap in (unsigned, signed):
        check_hap_file(hap)
    with unsigned.open("rb") as stream:
        consumer = validate_consumer(consumer_receipt, ci_sha256, revision, stream)
        signed_identity = verify_haps(stream, signed, consumer)
    if record.get("unsigned_hap") != consumer["unsigned_hap"] or record.get("signed_hap") != signed_identity:
        raise ValueError("Retained HAPs do not match the original device receipt")

    actual = device_receipt(directory, record["device"], revision, ci_sha256, consumer["unsigned_hap"],
                            signed_identity)
    if canonical(record) != canonical(actual):
        raise ValueError("Retained OpenHarmony lifecycle or log digests do not match the original device receipt")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--consumer-receipt", required=True, type=Path, help="consumer.json from the CI upload")
    parser.add_argument("--unsigned-hap", required=True, type=Path, help="unsigned HAP from that CI upload")
    parser.add_argument("--signed-hap", required=True, type=Path, help="signed HAP retained from the device run")
    parser.add_argument("--evidence", required=True, type=Path, help="retained device result directory")
    parser.add_argument("--revision", required=True, help="full candidate Git revision")
    parser.add_argument("--receipt-sha256", required=True, type=sha256,
                        help="independently recorded CI consumer digest")
    parser.add_argument("--device-receipt-sha256", required=True, type=sha256,
                        help="independently recorded digest printed by the original device run")
    args = parser.parse_args()
    try:
        result = replay(args.consumer_receipt, args.unsigned_hap, args.signed_hap, args.evidence,
                        args.revision, args.receipt_sha256, args.device_receipt_sha256)
    except (BadZipFile, KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    processes = ", ".join(str(launch["pid"]) for launch in result["lifecycle"]["launches"])
    print(f"Verified retained OpenHarmony lifecycle for {args.revision}: process IDs {processes}")


if __name__ == "__main__":
    main()
