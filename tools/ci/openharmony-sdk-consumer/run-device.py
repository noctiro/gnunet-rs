#!/usr/bin/env python3
"""Run the verified consumer HAP twice on an exclusive OpenHarmony test device."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4
from zipfile import BadZipFile, ZIP_STORED, ZipFile


ROOT = Path(__file__).resolve().parents[3]
BUNDLE = "org.gnunet.consumer"
ABILITY = "EntryAbility"
MODULE = "entry"
TAG = "GnunetConsumer"
PAGE_INFO = ".pages.info"
MAX_HAP_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_METADATA_BYTES = 1024 * 1024
LOG_PREFIX = re.compile(
    rf"^[0-9]{{2}}-[0-9]{{2}} \S+\s+([1-9][0-9]*)\s+[0-9]+\s+[A-Z] "
    rf"[A-Z][0-9A-Fa-f]+/{TAG}: "
)
BUNDLE_NAME = re.compile(r"\t[A-Za-z0-9_][A-Za-z0-9_.]*")


def hap_contents(path, *, signed):
    with ZipFile(path) as package:
        entries = package.infolist()
        if len(entries) > MAX_ENTRIES or sum(item.file_size for item in entries) > MAX_HAP_BYTES:
            raise ValueError(f"HAP contents exceed the consumer artifact limits: {path}")
        names = set()
        digests = {}
        for item in entries:
            name = item.orig_filename
            kind = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            if (name in names or name != item.filename or "\\" in name
                    or any(part in ("", ".", "..") for part in name.removesuffix("/").split("/"))
                    or kind not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)):
                raise ValueError(f"Invalid or duplicate HAP entry: {name!r}")
            names.add(name)
            if name == PAGE_INFO:
                # OpenHarmony hapsigner's -signCode 1 may add one stored page bitmap.
                if (not signed or item.compress_type != ZIP_STORED
                        or not 0 < item.file_size <= MAX_METADATA_BYTES or item.file_size % 8):
                    raise ValueError(f"Invalid signer page bitmap: {path}")
            with package.open(item) as data:
                digest = hashlib.file_digest(data, "sha256").digest()
            if name != PAGE_INFO:
                digests[name] = digest
        if "module.json" not in names or package.getinfo("module.json").file_size > MAX_METADATA_BYTES:
            raise ValueError(f"Missing or oversized module.json: {path}")
        manifest = json.loads(package.read("module.json"))
        if (manifest["app"]["bundleName"] != BUNDLE or manifest["module"]["name"] != MODULE
                or manifest["module"]["mainElement"] != ABILITY):
            raise ValueError(f"HAP does not contain the consumer entry ability: {path}")
        return digests


def verify_haps(unsigned, signed, log):
    baseline = hap_contents(unsigned, signed=False)
    package = hap_contents(signed, signed=True)
    if baseline != package:
        missing = sorted(baseline.keys() - package.keys())
        added = sorted(package.keys() - baseline.keys())
        changed = sorted(name for name in baseline.keys() & package.keys()
                         if baseline[name] != package[name])
        raise ValueError(f"Signing changed HAP entries: missing {missing}; added {added}; changed {changed}")
    with unsigned.open("rb") as input_file, signed.open("rb") as output_file:
        before = hashlib.file_digest(input_file, "sha256").hexdigest()
        after = hashlib.file_digest(output_file, "sha256").hexdigest()
    if before == after:
        raise ValueError("The signed HAP is identical to the unsigned HAP")
    print(f"Unsigned HAP SHA-256: {before}\nSigned HAP SHA-256: {after}", file=log, flush=True)


def run(log, *args, timeout=15, cwd=None, record_output=True):
    print(f"$ {shlex.join(args)}", file=log, flush=True)
    result = subprocess.run(
        args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", timeout=timeout,
    )
    if record_output or result.returncode:
        print(result.stdout, end="", file=log, flush=True)
    result.check_returncode()
    return result.stdout.strip("\r\n")


def bundle_inventory(log, hdc):
    # bm dump -a returns ID: <active user>: followed by tab-prefixed names.
    lines = run(log, *hdc, "shell", "bm", "dump", "-a", record_output=False).splitlines()
    if (not lines or not re.fullmatch(r"ID: [0-9]+:", lines[0])
            or any(not BUNDLE_NAME.fullmatch(line) for line in lines[1:])):
        raise RuntimeError("Could not confirm the active device account's bundle inventory")
    return lines[0], f"\t{BUNDLE}" in lines[1:]


def expect_reply(reply, expected):
    if reply.strip() != expected:
        raise RuntimeError(f"Device did not report {expected!r}: {reply!r}")


def package_command(log, hdc, command, argument, *, timeout, cwd=None):
    reply = run(log, *hdc, command, argument, timeout=timeout, cwd=cwd)
    marker = re.compile(rf"^\[Info\]App {command} path:.* msg:{command} bundle successfully\.$")
    # hdc writes the bundle manager result in the payload, independently of its exit status.
    if not any(marker.fullmatch(line) for line in reply.splitlines()):
        raise RuntimeError(f"hdc did not confirm the consumer {command}")


def receipt(log_output, token):
    prefix = f"GNUNET_LIFECYCLE {token} "
    messages = [(header[1], line[header.end():]) for line in log_output.splitlines()
                if (header := LOG_PREFIX.match(line)) and line[header.end():].startswith(prefix)]
    if not messages:
        return None
    if len(messages) != 1:
        raise RuntimeError("Consumer emitted multiple receipts for the same launch")
    return messages[0]


def launch(log, output, hdc, stage):
    token = uuid4().hex
    reply = run(log, *hdc, "shell", "aa", "start", "-a", ABILITY, "-b", BUNDLE,
                "-m", MODULE, "--ps", "gnunetProbe", token)
    expect_reply(reply, "start ability successfully.")
    deadline = time.monotonic() + 45
    log_path = output / f"openharmony-device-hilog-{stage}.log"
    with log_path.open("x", encoding="utf-8") as hilog:
        while (remaining := deadline - time.monotonic()) > 0:
            lines = run(hilog, *hdc, "shell", "hilog", "-T", TAG, "-e", token, "-z", "8",
                        timeout=min(remaining, 5))
            if lines.startswith(("[Fail]", "Error ", "error:")):
                raise RuntimeError(f"Could not read the consumer's HiLog: {lines}")
            result = receipt(lines, token)
            if result is not None:
                break
            time.sleep(min(0.5, max(0, deadline - time.monotonic())))
        else:
            raise TimeoutError(f"No consumer receipt for launch {stage}; see {log_path}")
    pid, message = result
    result_path = output / f"openharmony-device-receipt-{stage}.txt"
    with result_path.open("x", encoding="utf-8") as record:
        print(message, file=record)
    status = message.removeprefix(f"GNUNET_LIFECYCLE {token} ")
    if status.startswith("FAIL "):
        raise RuntimeError(f"Consumer launch {stage} failed: {status.removeprefix('FAIL ')}")
    ok = re.fullmatch(r"OK ([0-9a-f]{64}) ([1-9][0-9]{0,4}) ([1-9][0-9]{0,4})", status)
    if not ok or ok[1] == "0" * 64 or max(int(ok[2]), int(ok[3])) > 65535:
        raise ValueError(f"Consumer launch {stage} returned an invalid identity or listener port")
    expect_reply(run(log, *hdc, "shell", "aa", "force-stop", BUNDLE), "force stop process successfully.")
    return pid, ok[1]


def probe(log, output, hdc, signed):
    account, present = bundle_inventory(log, hdc)
    if present:
        raise RuntimeError(f"Refusing to replace an existing {BUNDLE} installation")
    print(f"Fresh install on account {account}", file=log, flush=True)
    try:
        package_command(log, hdc, "install", signed.name, timeout=240, cwd=signed.parent)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            "Install was not confirmed; inspect the test device before retrying. "
            "The runner has not claimed the bundle for cleanup."
        ) from error
    try:
        if bundle_inventory(log, hdc) != (account, True):
            raise RuntimeError("The fresh bundle is missing from the original device account")
        info = run(log, *hdc, "shell", "bm", "dump", "-n", BUNDLE, record_output=False)
        if not info.startswith(f"{BUNDLE}:\n"):
            raise RuntimeError("The device did not return bundle information for the consumer")
        if json.loads(info.split("\n", 1)[1])["applicationInfo"]["appProvisionType"] != "release":
            raise RuntimeError("The consumer requires release provisioning on OpenHarmony")
        first_pid, first = launch(log, output, hdc, 1)
        second_pid, second = launch(log, output, hdc, 2)
        if first_pid == second_pid:
            raise RuntimeError("The second OpenHarmony launch reused the first process ID")
        if first != second:
            raise RuntimeError("The OpenHarmony restart changed GNUnet's peer identity")
    finally:
        probe_failed = sys.exc_info()[0] is not None
        try:
            if bundle_inventory(log, hdc) != (account, True):
                raise RuntimeError("Refusing cleanup: the installed bundle or original device account changed")
            package_command(log, hdc, "uninstall", BUNDLE, timeout=60)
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
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Python 3.11 or newer is required")
    executable = shutil.which(args.hdc)
    if not executable:
        parser.error(f"OpenHarmony SDK hdc executable unavailable: {args.hdc}")
    if (args.target == "any" or args.target.startswith("-")
            or not re.fullmatch(r"[A-Za-z0-9_.:/%\[\]-]+", args.target)):
        parser.error("an explicit hdc connect key is required")
    for hap in (args.unsigned_hap, args.signed_hap):
        if hap.suffix != ".hap" or not hap.is_file() or not 0 < hap.stat().st_size <= MAX_HAP_BYTES:
            parser.error(f"expected a consumer HAP file of at most {MAX_HAP_BYTES} bytes: {hap}")
    output = args.output.resolve()
    target_root = ROOT / "target"
    if (target_root not in output.parents or not output.is_dir() or any(output.iterdir())):
        parser.error("output must be an empty directory beneath repository target/")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    log_path = output / "openharmony-device.log"
    try:
        with log_path.open("x", encoding="utf-8") as log:
            with TemporaryDirectory(prefix="consumer.", dir=output) as scratch:
                signed = Path(scratch) / "consumer.hap"
                shutil.copyfile(args.signed_hap, signed)
                verify_haps(args.unsigned_hap, signed, log)
                probe(log, output, (str(Path(executable).resolve()), "-t", args.target), signed)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, BadZipFile, subprocess.SubprocessError) as error:
        raise SystemExit(f"{error} (OpenHarmony command log: {log_path})") from error
    print("OpenHarmony device: node ready and stopped twice with the same peer identity")


if __name__ == "__main__":
    main()
