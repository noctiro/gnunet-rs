#!/usr/bin/env python3
"""Run the archive-linked app on each selected Apple simulator."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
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
from tempfile import mkdtemp
import time
from uuid import UUID, uuid4

from gns_https import https_fixture
from lifecycle import require_ok_receipt, validate_receipt


DEVICE_PREFIX = "com.apple.CoreSimulator.SimDeviceType."
RUNTIME_PREFIX = "com.apple.CoreSimulator.SimRuntime."
PROBE_STATE = ("Library", "Caches", "gnunet-probe-state")
PROBE_ERRORS = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)
SIMCTL_SERVICE_TIMEOUT = 120
SIMCTL_BOOT_TIMEOUT = 240
SIMCTL_LAUNCH_TIMEOUT = 240
VISIONOS_APP_PREPARATION_TIMEOUT = 300
VISIONOS_SHUTDOWN_TIMEOUT = 240
DIAGNOSTIC_TIMEOUT = 10
RECEIPT_TIMEOUT = 45


class NoCompatibleSimulator(ValueError):
    """The inventory has no available runtime for a requested device family."""


class AppPreparationTimeout(RuntimeError):
    def __init__(self, stage, error):
        super().__init__(str(error))
        self.stage = stage


class Probe(Enum):
    LIFECYCLE = "lifecycle"
    HTTPS = "https"

    @property
    def option(self):
        return f"--gnunet-{self.value}-probe"

    def validate(self, text, token):
        if self is Probe.LIFECYCLE:
            return validate_receipt(text, token)
        require_ok_receipt(text, token, "GNS HTTPS")


@dataclass(frozen=True)
class SimulatorPlatform:
    sdk: str
    bundle_platform: str
    runtime_platform: str
    environment: str
    families: tuple[tuple[str, str], ...]
    probe: Probe = Probe.LIFECYCLE

    def selected_families(self, platform_name, device_type):
        if device_type is None:
            return self.families
        families = tuple((family, prefix) for family, prefix in self.families
                         if device_type.startswith(DEVICE_PREFIX + prefix))
        if not families:
            raise ValueError(f"Expected a {platform_name} device type, got {device_type!r}")
        return families

    def selectors(self):
        return (os.environ.get(f"{self.environment}_RUNTIME"),
                os.environ.get(f"{self.environment}_DEVICE_TYPE"))


SIMULATOR_PLATFORMS = {
    "iOS": SimulatorPlatform("iphonesimulator", "iPhoneSimulator", "iOS", "GNUNET_IOS_SIM", (
        ("iPhone", "iPhone-"), ("iPad", "iPad-"),
    )),
    "visionOS": SimulatorPlatform("xrsimulator", "XRSimulator", "xrOS", "GNUNET_VISIONOS_SIM", (
        ("visionOS", "Apple-Vision-"),
    )),
    "tvOS": SimulatorPlatform("appletvsimulator", "AppleTVSimulator", "tvOS", "GNUNET_TVOS_SIM", (
        ("tvOS", "Apple-TV"),
    )),
    "watchOS": SimulatorPlatform("watchsimulator", "WatchSimulator", "watchOS", "GNUNET_WATCHOS_SIM", (
        ("watchOS", "Apple-Watch-"),
    ), probe=Probe.HTTPS),
}


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", value):
        raise ValueError(f"Invalid simulator OS version: {value!r}")
    parts = value.split(".")
    return tuple(map(int, parts)) + (0,) * (3 - len(parts))


def select_simulators(runtimes, minimum, runtime_id=None, device_type=None, *, platform_name="iOS", sdk_version=None):
    floor = version(minimum)
    preferred = version(sdk_version)[:2] if sdk_version is not None else None
    profile = SIMULATOR_PLATFORMS[platform_name]
    families = profile.selected_families(platform_name, device_type)
    runtime_prefix = f"{RUNTIME_PREFIX}{profile.runtime_platform}-"
    candidates = {family: [] for family, _ in families}
    for runtime in runtimes:
        identifier = runtime["identifier"]
        if (runtime.get("isAvailable") is not True
                or not identifier.startswith(runtime_prefix)
                or (runtime_id is not None and identifier != runtime_id)):
            continue
        release = version(runtime["version"])
        if release < floor:
            continue
        for family, prefix in families:
            for device in runtime["supportedDeviceTypes"]:
                model = device["identifier"]
                if (model.startswith(DEVICE_PREFIX + prefix)
                        and (device_type is None or model == device_type)):
                    candidates[family].append((release[:2] == preferred, release, identifier, model))
                    break  # Preserve CoreSimulator's ordering of supported models.
    selected = []
    for family, available in candidates.items():
        if not available:
            raise NoCompatibleSimulator(f"No compatible {family} simulator for {minimum}+ "
                                        f"(runtime={runtime_id or 'any'}, device={device_type or 'any'})")
        _, _, runtime, model = max(available)
        selected.append((family, runtime, model))
    return selected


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
    if result.stdout:
        print(result.stdout.rstrip("\r\n"), file=log, flush=True)
    result.check_returncode()
    return result.stdout.strip()


def installed_simulators(log, simctl, platform_name, minimum, *, sdk_version=None):
    profile = SIMULATOR_PLATFORMS[platform_name]
    command = (*simctl, "list", "runtimes", "--json")
    try:
        listing = run(log, *command, timeout=SIMCTL_SERVICE_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        print(f"{error}; retrying runtime discovery once", file=log, flush=True)
        listing = run(log, *command, timeout=SIMCTL_SERVICE_TIMEOUT)
    inventory = json.loads(listing)
    return select_simulators(inventory["runtimes"], minimum, *profile.selectors(), platform_name=platform_name,
                             sdk_version=sdk_version)


def ensure_runtime(log, platform_name, minimum):
    simctl = ("xcrun", "simctl")
    profile = SIMULATOR_PLATFORMS[platform_name]
    try:
        installed_simulators(log, simctl, platform_name, minimum)
    except NoCompatibleSimulator:
        if any(selector is not None for selector in profile.selectors()):
            raise  # A download must not override an explicit runtime or model.
        run(log, "xcodebuild", "-downloadPlatform", platform_name,
            "-architectureVariant", "arm64", timeout=900)
        installed_simulators(log, simctl, platform_name, minimum)


def wait_for_receipt(receipt):
    deadline = time.monotonic() + RECEIPT_TIMEOUT
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            return receipt.read_text(encoding="utf-8")
        except FileNotFoundError:
            time.sleep(min(0.25, remaining))
    return None


def launch(log, output, simctl, device, bundle, state, mode, argument_value, stage, *, family):
    token = uuid4().hex
    receipt = state / f"gnunet-{mode.value}-{token}.json"
    if receipt.exists():
        raise RuntimeError(f"Refusing an existing receipt for launch {stage}")
    stdout = output / f"simulator-app-{stage}.stdout.log"
    stderr = output / f"simulator-app-{stage}.stderr.log"
    verified = False
    try:
        launch_timeout = None
        try:
            run(log, *simctl, "launch", f"--stdout={stdout}", f"--stderr={stderr}", device, bundle,
                mode.option, token, state, argument_value, timeout=SIMCTL_LAUNCH_TIMEOUT)
        except subprocess.TimeoutExpired as error:
            launch_timeout = error
            message = f"{family}: simctl launch {stage} timed out after {error.timeout}s; waiting for the app receipt"
            print(message, file=log, flush=True)
            print(message, file=sys.stderr, flush=True)

        text = wait_for_receipt(receipt)
        if text is None:
            if launch_timeout is not None:
                raise launch_timeout
            raise TimeoutError(f"App launch {stage} did not publish a receipt; see {stdout} and {stderr}")
        (output / f"simulator-receipt-{stage}.json").write_text(text, encoding="utf-8")
        result = mode.validate(text, token)
        verified = True
        return result
    except (OSError, subprocess.SubprocessError) as error:
        print(f"Simulator launch {stage}: {error}", file=log, flush=True)
        simulator_diagnostics(log, output, simctl, device)
        raise
    finally:
        try:
            run(log, *simctl, "terminate", device, bundle, timeout=SIMCTL_SERVICE_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as error:
            if verified:
                raise
            print(f"Simulator app termination: {error}", file=log, flush=True)


def prepare(app, log, scratch, platform_name):
    profile = SIMULATOR_PLATFORMS[platform_name]
    with (app / "Info.plist").open("rb") as plist:
        info = plistlib.load(plist)
    if info.get("CFBundleSupportedPlatforms") != [profile.bundle_platform]:
        raise ValueError(f"{app}: expected an app built for the {platform_name} simulator")
    # The already verified extensions are link evidence. Install the same app
    # executable without the providers or any deployment entitlements.
    staged = scratch / app.name
    run(log, "ditto", app, staged)
    if profile.probe is Probe.LIFECYCLE:
        shutil.rmtree(staged / "PlugIns")
    run(log, "codesign", "--force", "--sign", "-", staged)
    run(log, "codesign", "--verify", "--strict", staged)
    run(log, "xcodebuild", "-version")
    devices = scratch / "Devices"
    devices.mkdir(mode=0o700)
    simctl = ("xcrun", "simctl", "--set", devices)
    sdk_version = None
    if platform_name == "visionOS" and profile.selectors()[0] is None:
        sdk_version = run(log, "xcrun", "--sdk", profile.sdk, "--show-sdk-version")
    selected = installed_simulators(log, simctl, platform_name, info["MinimumOSVersion"], sdk_version=sdk_version)
    return staged, info["CFBundleIdentifier"], simctl, selected


@contextmanager
def simulator_device(log, simctl, name, model, runtime, pending, *, shutdown_timeout=SIMCTL_SERVICE_TIMEOUT):
    # A timed-out create can still leave CoreSimulator writing to its set.
    pending.add(name)
    device = str(UUID(run(
        log, *simctl, "create", name, model, runtime, timeout=SIMCTL_SERVICE_TIMEOUT,
    ))).upper()
    completed = False
    try:
        yield device
        completed = True
    finally:
        try:
            run(log, *simctl, "shutdown", device, timeout=shutdown_timeout)
        except (OSError, subprocess.SubprocessError) as error:
            # The device may already be shut down. Deletion certifies retirement.
            print(f"Simulator shutdown: {error}", file=log, flush=True)
        try:
            run(log, *simctl, "delete", device, timeout=SIMCTL_SERVICE_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"Simulator delete: {error}", file=log, flush=True)
            if completed:
                raise
        else:
            pending.remove(name)


@contextmanager
def simulator_workspace():
    scratch = Path(mkdtemp(prefix="gnunet-sim.", dir="/private/tmp"))
    pending = set()
    try:
        yield scratch, pending
    finally:
        failed = sys.exc_info()[0] is not None
        if pending:
            print(f"CoreSimulator still owns devices under {scratch}: {', '.join(sorted(pending))}",
                  file=sys.stderr)
        else:
            try:
                shutil.rmtree(scratch)
            except OSError as error:
                if not failed:
                    raise
                print(f"Simulator workspace cleanup: {error}", file=sys.stderr)


def simulator_diagnostics(log, output, simctl, device):
    system_log = Path.home() / "Library/Logs/CoreSimulator" / device / "system.log"
    try:
        with system_log.open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
            (output / "system-tail.log").write_bytes(stream.read(65536))
    except OSError as error:
        print(f"CoreSimulator log: {error}", file=log, flush=True)
    for args in (("list", "devices"), ("spawn", device, "launchctl", "list")):
        try:
            run(log, *simctl, *args, timeout=DIAGNOSTIC_TIMEOUT)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Simulator diagnostics: {error}", file=log, flush=True)


def prepare_app(log, output, simctl, device, staged, bundle, *, timeout):
    stage = "install"
    try:
        run(log, *simctl, "install", device, staged, timeout=timeout)
        stage = "container"
        container = Path(run(log, *simctl, "get_app_container", device, bundle, "data", timeout=timeout))
        if not container.is_absolute() or not container.is_dir():
            raise RuntimeError("Simulator did not provide an app data container")
        return container
    except PROBE_ERRORS as error:
        print(f"Simulator {stage}: {error}", file=log, flush=True)
        simulator_diagnostics(log, output, simctl, device)
        if isinstance(error, subprocess.TimeoutExpired):
            raise AppPreparationTimeout(stage, error) from error
        raise


def probe(log, output, staged, bundle, simctl, family, runtime, model, scratch, mode, pending):
    scratch.mkdir(mode=0o700)
    vision = family == "visionOS"
    with simulator_device(log, simctl, f"GNUnet {family}", model, runtime, pending,
                          shutdown_timeout=VISIONOS_SHUTDOWN_TIMEOUT if vision else SIMCTL_SERVICE_TIMEOUT) as device:
        run(log, *simctl, "bootstatus", device, "-b", timeout=SIMCTL_BOOT_TIMEOUT)
        container = prepare_app(log, output, simctl, device, staged, bundle,
                                timeout=VISIONOS_APP_PREPARATION_TIMEOUT if vision else SIMCTL_SERVICE_TIMEOUT)
        state = container.joinpath(*PROBE_STATE)
        state.mkdir(mode=0o700, parents=True)
        if mode is Probe.HTTPS:
            with https_fixture(run, log, scratch) as (origin, root_certificate):
                run(log, *simctl, "keychain", device, "add-root-cert", root_certificate)
                launch(log, output, simctl, device, bundle, state, mode, origin, 1, family=family)
            return None

        # Darwin sockaddr_un.sun_path has 104 bytes including the terminator.
        if len(os.fsencode(scratch / "transport")) >= 104:
            raise RuntimeError("The private simulator IPC path is too long")
        first = launch(log, output, simctl, device, bundle, state, mode, scratch, 1, family=family)
        second = launch(log, output, simctl, device, bundle, state, mode, scratch, 2, family=family)
        if first != second:
            raise RuntimeError("The simulator restart changed GNUnet's peer identity")
    return first


def interrupted(signum, _frame):
    raise KeyboardInterrupt(f"Simulator probe interrupted by signal {signum}")


def probe_simulators(app, output, scratch, platform_name, pending):
    mode = SIMULATOR_PLATFORMS[platform_name].probe
    output = output.resolve()
    output.mkdir(mode=0o700, exist_ok=True)
    setup_log = output / ("setup.log" if platform_name == "iOS" else f"setup-{platform_name.lower()}.log")
    try:
        with setup_log.open("x", encoding="utf-8") as log:
            staged, bundle, simctl, selected = prepare(app, log, scratch, platform_name)
    except (KeyError, *PROBE_ERRORS) as error:
        raise RuntimeError(f"{error} (simulator setup log: {setup_log})") from error

    failures = []
    for family, runtime, model in selected:
        device_output = output / family.lower()
        device_output.mkdir(mode=0o700)
        log_path = device_output / "simulator.log"

        def attempt(workspace):
            with log_path.open("x", encoding="utf-8") as log:
                return probe(log, device_output, staged, bundle, simctl, family, runtime, model,
                             workspace, mode, pending)

        try:
            try:
                peer = attempt(scratch / family.lower())
            except AppPreparationTimeout as error:
                if family != "visionOS" or pending:
                    raise
                prefix = f"{error.stage}-timeout"
                log_path.rename(device_output / f"{prefix}.log")
                system_log = device_output / "system-tail.log"
                if system_log.exists():
                    system_log.rename(device_output / f"{prefix}-system.log")
                print(f"visionOS {error.stage} timed out; retrying once on a fresh device", file=sys.stderr)
                peer = attempt(scratch / "visionos-retry")
            # The original app launches may have left receipts even if native
            # simulator retirement failed. Publish the model result only once
            # the app identity check and device deletion both succeeded.
            with (device_output / "device.json").open("x", encoding="utf-8") as receipt:
                report = {
                    "schema": 1, "platform": platform_name, "family": family,
                    "runtime": runtime, "device_type": model,
                }
                report.update({"operation": "gns-https"} if mode is Probe.HTTPS else {"peer": peer})
                json.dump(report, receipt)
                receipt.write("\n")
        except PROBE_ERRORS as error:
            failures.append(f"{family}: {error} (simulator command log: {log_path})")
        else:
            message = ("HTTPS record, empty response, unknown name and cancellation checks passed"
                       if mode is Probe.HTTPS
                       else "node ready and stopped twice with the same peer identity")
            print(f"{family} simulator: {message}")
    if failures:
        raise RuntimeError("\n".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("profiles", help="List the simulator SDKs and their platform names")
    prepare_runtime = commands.add_parser("prepare", help="Install a missing simulator runtime")
    prepare_runtime.add_argument("platform", choices=SIMULATOR_PLATFORMS)
    prepare_runtime.add_argument("minimum")
    prepare_runtime.add_argument("log", type=Path)
    probe_app = commands.add_parser("run", help="Run the archive-linked application")
    probe_app.add_argument("app", type=Path)
    probe_app.add_argument("output_directory", type=Path)
    probe_app.add_argument("--platform", choices=SIMULATOR_PLATFORMS, required=True)
    args = parser.parse_args()
    if args.command == "profiles":
        for name, profile in SIMULATOR_PLATFORMS.items():
            print(f"{profile.sdk}\t{name}")
        return
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("The Apple simulator probe requires an arm64 macOS host")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == "prepare":
            with args.log.open("x", encoding="utf-8") as log:
                try:
                    ensure_runtime(log, args.platform, args.minimum)
                except PROBE_ERRORS as error:
                    raise RuntimeError(f"{error} (simulator runtime log: {args.log})") from error
        else:
            with simulator_workspace() as (scratch, pending):
                probe_simulators(args.app, args.output_directory / "simulator", scratch, args.platform, pending)
    except (*PROBE_ERRORS, KeyboardInterrupt) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
