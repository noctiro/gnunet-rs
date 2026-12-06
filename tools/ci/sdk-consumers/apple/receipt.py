"""Record linkage and lifecycle evidence for a distributed Apple SDK."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

from artifacts import DIRECTORY_ENTRIES, EvidenceFiles, identity, METADATA_BYTES
from run_native import NATIVE_PROFILES
from run_simulator import Probe, SIMULATOR_PLATFORMS
from runtime_evidence import verify_runtime_evidence


REPO = Path(__file__).resolve().parents[4]


def checkout_state():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", REPO, *args], text=True)

    revision = git("rev-parse", "--verify", "HEAD^{commit}").strip()
    changes = git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none")
    return revision, not changes


def receipt_bytes(receipt):
    return (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")


def consumer_receipt(root, archive, digest, revision, clean):
    files = EvidenceFiles(root)

    def record(path):
        raw = files.read(path)
        report = json.loads(raw)
        if not isinstance(report, dict):
            raise ValueError(f"Expected an Apple SDK runtime record: {path}")
        return report, identity(path, hashlib.sha256(raw).hexdigest())

    def launches(output, receipt, console, count=2):
        return [
            {"receipt": files.identity(output / receipt.format(stage), METADATA_BYTES),
             "console": files.identity(output / console.format(stage))}
            for stage in range(1, count + 1)
        ]

    links = Path("links")
    profiles = []
    rows = files.read(links / "profiles.tsv").decode("utf-8").splitlines()
    if not 0 < len(rows) <= DIRECTORY_ENTRIES:
        raise ValueError("Expected a bounded set of verified Apple SDK link profiles")
    for line in rows:
        profile, sdk, arch, families, version, build, minimum, dns_minimum, extensions = line.split("\t")
        if not all(re.fullmatch(r"[a-z0-9_-]+", value) for value in (profile, arch)):
            raise ValueError("Invalid Apple SDK link profile or architecture name")
        profiles.append({
            "profile": profile,
            "sdk": sdk,
            "arch": arch,
            "device_families": list(map(int, families.split())),
            "sdk_version": version,
            "sdk_build": build,
            "minimum_os": minimum,
            "dns_proxy_minimum_os": None if dns_minimum == "-" else dns_minimum,
            "extensions": extensions.split(),
            "log": files.identity(links / f"{profile}-{arch}.log"),
        })
    devices = []
    setup_logs = []
    for path, directory in files.children(Path("simulator")):
        if not directory:
            if path.name.startswith("setup") and path.suffix == ".log":
                setup_logs.append(files.identity(path))
            continue
        device, record_identity = record(path / "device.json")
        https = SIMULATOR_PLATFORMS[device["platform"]].probe is Probe.HTTPS
        if (https and device.get("operation") != "gns-https") or (not https and "operation" in device):
            raise ValueError(f"Unexpected Apple SDK simulator operation: {path}")
        devices.append({
            "device": device,
            "record": record_identity,
            "command_log": files.identity(path / "simulator.log"),
            "launches": launches(path, "simulator-receipt-{}.json", "simulator-app-{}.log", count=1 if https else 2),
        })
    native = []
    for path, directory in files.children(Path("native")):
        if not directory:
            continue
        host, record_identity = record(path / "host.json")
        native.append({
            "host": host,
            "record": record_identity,
            "launches": launches(path, "receipt-{}.json", "app-{}.log"),
        })
    return {
        "schema": 6,
        "kind": "apple-sdk-consumer",
        "consumer_revision": revision,
        "consumer_clean": clean,
        "sdk_archive": {"name": archive.name, "sha256": digest},
        "xcode": files.read(Path("xcode.txt")).decode("utf-8").splitlines(),
        "link_profiles": profiles,
        "simulator_apps": devices,
        "simulator_setup_logs": setup_logs,
        "native_apps": native,
    }


def require_coverage(kind, expected, observed):
    required = Counter(expected)
    actual = Counter(observed)
    if required != actual:
        details = []
        for description, difference in (("missing", required - actual), ("unexpected", actual - required)):
            if difference:
                details.append(f"{description}: {', '.join('/'.join(key) for key in sorted(difference.elements()))}")
        raise ValueError(f"{kind} probe coverage mismatch ({'; '.join(details)})")


def verify_link_coverage(receipt, expected):
    require_coverage(
        "Link", expected,
        ((item["profile"], item["arch"]) for item in receipt["link_profiles"]),
    )


def verify_run_coverage(receipt, *, simulator, native_arch, use_simulator_overrides=True):
    profiles = {(item["profile"], item["arch"]) for item in receipt["link_profiles"]}
    expected_simulator = []
    if simulator:
        for name, profile in SIMULATOR_PLATFORMS.items():
            if (profile.sdk, "arm64") in profiles:
                model = profile.selectors()[1] if use_simulator_overrides else None
                expected_simulator.extend((name, family) for family, _ in profile.selected_families(name, model))
        if not expected_simulator:
            raise ValueError("Simulator probes require a linked arm64 simulator app")
    require_coverage(
        "Simulator", expected_simulator,
        ((case["device"]["platform"], case["device"]["family"]) for case in receipt["simulator_apps"]),
    )

    expected_native = [
        (name, native_arch) for name in NATIVE_PROFILES if (name, native_arch) in profiles
    ]
    if native_arch is not None and not expected_native:
        raise ValueError(f"Native probes require a linked {native_arch} Mac app")
    require_coverage(
        "Native", expected_native,
        ((case["host"]["profile"], case["host"]["arch"]) for case in receipt["native_apps"]),
    )


def main():
    def link_key(value):
        parts = tuple(value.split("/"))
        if len(parts) != 2 or not all(parts):
            raise argparse.ArgumentTypeError("expected PROFILE/ARCH")
        return parts

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--expect-link", action="append", required=True, type=link_key)
    parser.add_argument("--run-simulator", action="store_true")
    parser.add_argument("--native-arch", choices=("arm64", "x86_64"))
    args = parser.parse_args()
    try:
        revision, clean = checkout_state()
        receipt = consumer_receipt(args.root, args.archive, args.digest, revision, clean)
        verify_link_coverage(receipt, args.expect_link)
        verify_run_coverage(receipt, simulator=args.run_simulator, native_arch=args.native_arch)
        verify_runtime_evidence(args.root, receipt)
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
    with (args.root / "consumer.json").open("xb") as stream:
        stream.write(receipt_bytes(receipt))


if __name__ == "__main__":
    main()
