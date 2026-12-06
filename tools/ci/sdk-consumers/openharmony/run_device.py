#!/usr/bin/env python3
"""Exercise listening and outbound TCP on an exclusive OpenHarmony test device."""

import argparse
import json
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4
from zipfile import BadZipFile

from device_evidence import (
    ACCOUNT, BUNDLE_INFO, BUNDLE_LIST, DEVICE_LOG, DEVICE_RECEIPT, INSTALL, PEER_PROFILES,
    STARTED, STOP, STOPPED, UNINSTALL, device_receipt, expect_reply, hilog_args,
    hilog_name, launch_record, package_result, start_args, valid_target,
)
from hap import BUNDLE, HAP_NAME, check_hap_file, verify_haps
from provenance import ROOT, checkout_revision, sha256, validate_consumer, write_receipt

BUNDLE_NAME = re.compile(r"\t[A-Za-z0-9_][A-Za-z0-9_.]*")


def run(log, *args, timeout=15, cwd=None, record_output=True, raw=False):
    print(f"$ {shlex.join(args)}", file=log, flush=True)
    result = subprocess.run(
        args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=timeout,
    )
    if raw and not record_output and not result.returncode:
        return result.stdout
    reply = result.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if record_output or result.returncode:
        print(reply, file=log, flush=True)
    result.check_returncode()
    return result.stdout if raw else reply


def bundle_inventory(log, hdc):
    # bm dump -a returns ID: <active user>: followed by tab-prefixed names.
    lines = run(log, *hdc, *BUNDLE_LIST, record_output=False).splitlines()
    if (not lines or not ACCOUNT.fullmatch(lines[0])
            or any(not BUNDLE_NAME.fullmatch(line) for line in lines[1:])):
        raise RuntimeError("Could not confirm the active device account's bundle inventory")
    present = f"\t{BUNDLE}" in lines[1:]
    print(lines[0], "present" if present else "absent", sep="\n", file=log, flush=True)
    return lines[0], present


def package_command(log, hdc, args, *, timeout, cwd=None):
    package_result(run(log, *hdc, *args, timeout=timeout, cwd=cwd), args[0])


def launch(log, output, hdc, stage, profile):
    token = uuid4().hex
    expect_reply(run(log, *hdc, *start_args(token, profile)), STARTED)
    deadline = time.monotonic() + 45
    log_path = output / hilog_name(stage)
    while (remaining := deadline - time.monotonic()) > 0:
        raw = run(log, *hdc, *hilog_args(token), timeout=min(remaining, 5), record_output=False, raw=True)
        try:
            result = launch_record(raw, token, profile)
        except (ValueError, RuntimeError):
            with log_path.open("xb") as capture:
                capture.write(raw)
            raise
        if result is not None:
            with log_path.open("xb") as capture:
                capture.write(raw)
            expect_reply(run(log, *hdc, *STOP), STOPPED)
            return
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))
    raise TimeoutError(f"No consumer receipt for launch {stage}")


def probe(log, output, hdc, signed):
    account, present = bundle_inventory(log, hdc)
    if present:
        raise RuntimeError(f"Refusing to replace an existing {BUNDLE} installation")
    try:
        package_command(log, hdc, INSTALL, timeout=240, cwd=signed.parent)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            "Install was not confirmed; inspect the test device before retrying. "
            "The runner has not claimed the bundle for cleanup."
        ) from error
    try:
        if bundle_inventory(log, hdc) != (account, True):
            raise RuntimeError("The fresh bundle is missing from the original device account")
        info = run(log, *hdc, *BUNDLE_INFO, record_output=False)
        if not info.startswith(f"{BUNDLE}:\n"):
            raise RuntimeError("The device did not return bundle information for the consumer")
        if json.loads(info.split("\n", 1)[1])["applicationInfo"]["appProvisionType"] != "release":
            raise RuntimeError("The consumer requires release provisioning on OpenHarmony")
        print("release", file=log, flush=True)
        for stage, profile in enumerate(PEER_PROFILES, 1):
            launch(log, output, hdc, stage, profile)
    finally:
        probe_failed = sys.exc_info()[0] is not None
        try:
            if bundle_inventory(log, hdc) != (account, True):
                raise RuntimeError("Refusing cleanup: the installed bundle or original device account changed")
            package_command(log, hdc, UNINSTALL, timeout=60)
            if bundle_inventory(log, hdc) != (account, False):
                raise RuntimeError("The consumer bundle was not removed from the original device account")
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            if not probe_failed:
                raise
            print(f"Consumer cleanup failed: {error}", file=log, flush=True)


def interrupted(signum, _frame):
    raise RuntimeError(f"OpenHarmony probe interrupted by signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hdc", help="OpenHarmony SDK hdc executable")
    parser.add_argument("target", help="explicit hdc connect key for the exclusive test device")
    parser.add_argument("unsigned_hap", type=Path, help="verified unsigned CI consumer HAP")
    parser.add_argument("signed_hap", type=Path, help="the same consumer HAP with release provisioning")
    parser.add_argument("output", type=Path, help="empty directory beneath repository target/")
    parser.add_argument("--consumer-receipt", required=True, type=Path,
                        help="consumer.json from the same CI artifact as the unsigned HAP")
    parser.add_argument("--receipt-sha256", required=True, type=sha256,
                        help="consumer receipt SHA-256 recorded in the original CI run summary")
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Python 3.11 or newer is required")
    executable = shutil.which(args.hdc)
    if not executable:
        parser.error(f"OpenHarmony SDK hdc executable unavailable: {args.hdc}")
    if not valid_target(args.target):
        parser.error("an explicit hdc connect key is required")
    output = args.output.resolve()
    target_root = ROOT / "target"
    if (target_root not in output.parents or not output.is_dir() or any(output.iterdir())):
        parser.error("output must be an empty directory beneath repository target/")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    log_path = output / DEVICE_LOG
    try:
        for hap in (args.unsigned_hap, args.signed_hap):
            check_hap_file(hap)
        with log_path.open("x", encoding="utf-8") as log:
            revision = checkout_revision()
            with args.unsigned_hap.open("rb") as unsigned:
                consumer = validate_consumer(args.consumer_receipt, args.receipt_sha256, revision, unsigned)
                with TemporaryDirectory(prefix="consumer.", dir=output) as scratch:
                    signed = Path(scratch) / HAP_NAME
                    shutil.copyfile(args.signed_hap, signed)
                    signed_hap = verify_haps(unsigned, signed, consumer)
                    print(f"Unsigned HAP SHA-256: {consumer['unsigned_hap']['sha256']}\n"
                          f"Signed HAP SHA-256: {signed_hap['sha256']}", file=log, flush=True)
                    probe(log, output, (str(Path(executable).resolve()), "-t", args.target), signed)
        receipt_digest = write_receipt(output / DEVICE_RECEIPT, device_receipt(
            output, args.target, revision, args.receipt_sha256, consumer["unsigned_hap"], signed_hap))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, BadZipFile, subprocess.SubprocessError) as error:
        raise SystemExit(f"{error} (OpenHarmony command log: {log_path})") from error
    print("OpenHarmony device: listening restart and outbound TCP kept the same peer identity")
    print(f"OpenHarmony device receipt SHA-256: {receipt_digest}")


if __name__ == "__main__":
    main()
