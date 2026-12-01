#!/usr/bin/env python3
"""Run the archive-linked app twice on one disposable iOS simulator."""

import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import UUID, uuid4


RUNTIME = "com.apple.CoreSimulator.SimRuntime.iOS-18-5"
DEVICE_TYPE = "com.apple.CoreSimulator.SimDeviceType.iPhone-16"


def run(log, *args, timeout=30):
    print(f"$ {shlex.join(map(str, args))}", file=log, flush=True)
    try:
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=log,
            text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        if error.stdout:
            print(error.stdout.decode(errors="replace"), end="", file=log, flush=True)
        raise
    print(result.stdout, end="", file=log, flush=True)
    result.check_returncode()
    return result.stdout.strip()


def validate_receipt(text, token):
    receipt = json.loads(text)
    if not isinstance(receipt, dict) or receipt.get("token") != token:
        raise ValueError("Simulator receipt has a missing or unexpected token")
    if receipt.get("ok") is not True:
        raise RuntimeError(f"GNUnet lifecycle failed: {receipt.get('error')}")
    peer = receipt.get("peer")
    if not isinstance(peer, str) or not re.fullmatch(r"[0-9a-f]{64}", peer) or peer == "0" * 64:
        raise ValueError("Simulator receipt has an invalid peer identity")
    for key in ("tcpPort", "udp4Port"):
        port = receipt.get(key)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"Simulator receipt has an invalid {key}")
    return peer


def launch(log, output, simctl, device, bundle, container, state, ipc, stage):
    token = uuid4().hex
    receipt = container / "Documents" / f"gnunet-lifecycle-{token}.json"
    if receipt.exists():
        raise RuntimeError(f"Refusing an existing receipt for launch {stage}")
    args = (*simctl, "launch", "--console", device, bundle,
            "--gnunet-lifecycle-probe", token, state, ipc)
    print(f"$ {shlex.join(map(str, args))}", file=log, flush=True)
    console_log = output / f"simulator-app-{stage}.log"
    with console_log.open("w", encoding="utf-8") as console:
        process = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=console, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                status = process.poll()
                if status is not None:
                    raise RuntimeError(f"App launch {stage} exited early ({status}); see {console_log}")
                if receipt.is_file():
                    text = receipt.read_text(encoding="utf-8")
                    (output / f"simulator-receipt-{stage}.json").write_text(text, encoding="utf-8")
                    peer = validate_receipt(text, token)
                    run(log, *simctl, "terminate", device, bundle)
                    return peer
                time.sleep(0.25)
            raise TimeoutError(f"App launch {stage} did not publish a receipt; see {console_log}")
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


def probe(app, output, log, scratch):
    # The already verified extensions are link evidence. Install the same app
    # executable without the providers or any deployment entitlements.
    staged = scratch / app.name
    run(log, "ditto", app, staged)
    shutil.rmtree(staged / "PlugIns")
    run(log, "codesign", "--force", "--sign", "-", staged)
    run(log, "codesign", "--verify", "--strict", staged)
    with (staged / "Info.plist").open("rb") as plist:
        bundle = plistlib.load(plist)["CFBundleIdentifier"]

    run(log, "xcodebuild", "-version")
    devices = scratch / "Devices"
    devices.mkdir(mode=0o700)
    simctl = ("xcrun", "simctl", "--set", devices)
    inventory = json.loads(run(log, *simctl, "list", "--json"))
    runtime = next((item for item in inventory["runtimes"] if item["identifier"] == RUNTIME), None)
    if not runtime or runtime.get("isAvailable") is not True:
        raise RuntimeError(f"The simulator runtime {RUNTIME} is unavailable")
    if not any(item["identifier"] == DEVICE_TYPE for item in inventory["devicetypes"]):
        raise RuntimeError(f"The simulator device type {DEVICE_TYPE} is unavailable")
    device = str(UUID(run(log, *simctl, "create", "GNUnet consumer", DEVICE_TYPE, RUNTIME))).upper()
    try:
        run(log, *simctl, "bootstatus", device, "-b", timeout=180)
        run(log, *simctl, "install", device, staged, timeout=60)
        container = Path(run(log, *simctl, "get_app_container", device, bundle, "data"))
        if not container.is_absolute() or not container.is_dir():
            raise RuntimeError("Simulator did not provide an app data container")
        state = container / "gnunet-probe-state"
        ipc = scratch / "ipc"
        # Darwin sockaddr_un.sun_path has 104 bytes including the terminator.
        if len(os.fsencode(ipc / "transport")) >= 104:
            raise RuntimeError("The private simulator IPC path is too long")
        state.mkdir(mode=0o700)
        ipc.mkdir(mode=0o700)
        first = launch(log, output, simctl, device, bundle, container, state, ipc, 1)
        second = launch(log, output, simctl, device, bundle, container, state, ipc, 2)
        if first != second:
            raise RuntimeError("The simulator restart changed GNUnet's peer identity")
    finally:
        probe_failed = sys.exc_info()[0] is not None
        try:
            run(log, *simctl, "shutdown", device, timeout=30)
        except subprocess.SubprocessError as error:
            # The device may already have shut down after a boot failure.
            if not probe_failed:
                raise
            print(f"Simulator shutdown: {error}", file=log, flush=True)
        finally:
            cleanup_failed = sys.exc_info()[0] is not None
            try:
                run(log, *simctl, "delete", device, timeout=30)
            except subprocess.SubprocessError as error:
                if not cleanup_failed:
                    raise
                print(f"Simulator deletion: {error}", file=log, flush=True)


def interrupted(signum, _frame):
    raise RuntimeError(f"Simulator probe interrupted by signal {signum}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} APP OUTPUT_DIRECTORY")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("The iOS simulator probe requires an arm64 macOS host")
    app, output = map(Path, sys.argv[1:])
    signal.signal(signal.SIGTERM, interrupted)
    log_path = output / "simulator.log"
    try:
        with log_path.open("w", encoding="utf-8") as log:
            with TemporaryDirectory(prefix="gnunet-ios.", dir="/private/tmp") as directory:
                probe(app, output, log, Path(directory))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"{error} (simulator command log: {log_path})") from error
    print("iOS simulator: node ready and stopped twice with the same peer identity")


if __name__ == "__main__":
    main()
