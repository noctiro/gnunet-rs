#!/usr/bin/env python3
"""Build and verify an unsigned DNS application archive on a native macOS host."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import stat
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[3]
ARCHITECTURES = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
PACKAGE = "gnunet-service-dns"
APP = "GNUnet DNS.app"
APP_ID = "org.example.gnunet.dns"
PROVIDER_ID = f"{APP_ID}.proxy"
APP_GROUP = f"ABCDE12345.{APP_ID}"
CONTROL = "gnunet-dns-control"
PROVIDER = "gnunet-dns-proxy"
MINIMUM_MACOS = "15.0"
ARCHIVE = "gnunet-dns-unsigned.zip"
RECEIPT = "unsigned-package.json"


def output_of(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def run(*command, env=None):
    subprocess.run(command, cwd=ROOT, env=env, check=True)


def source_revision():
    revision = output_of("git", "--no-optional-locks", "rev-parse", "--verify", "HEAD^{commit}")
    if output_of("git", "--no-optional-locks", "status", "--porcelain=v1",
                 "--untracked-files=normal", "--ignore-submodules=none"):
        raise ValueError("unsigned package verification requires a clean Git checkout")
    return revision


def require_native_host(target):
    arch = ARCHITECTURES[target]
    if (platform.system() != "Darwin" or platform.machine() != arch
            or output_of("rustc", "--print", "host-tuple") != target
            or (arch == "x86_64" and output_of("/usr/sbin/sysctl", "-in", "sysctl.proc_translated") == "1")):
        raise ValueError(f"{target} requires a native macOS {arch} host and Rust toolchain")
    return arch


def cargo_env():
    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "1")
    env["MACOSX_DEPLOYMENT_TARGET"] = MINIMUM_MACOS
    return env


def build(target, env):
    metadata = json.loads(output_of("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    package, = (entry for entry in metadata["packages"] if entry["name"] == PACKAGE)
    binaries = Path(metadata["target_directory"]) / target / "release"
    for feature, binary in (("macos-dns-proxy", PROVIDER), ("macos-dns-control", CONTROL)):
        run("cargo", "build", "--locked", "--release", "--target", target, "--package", PACKAGE,
            "--no-default-features", "--features", feature, "--bin", binary, env=env)
    return binaries, package["version"]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(directory):
    entries = {}
    for path in directory.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            identity = None
        elif stat.S_ISREG(mode):
            identity = (bool(mode & 0o111), sha256(path))
        else:
            raise ValueError(f"expected an ordinary directory or file: {path}")
        entries[path.relative_to(directory)] = identity
    return entries


def require_plist(path, expected):
    with path.open("rb") as stream:
        document = plistlib.load(stream)
    if not isinstance(document, dict):
        raise ValueError(f"expected a plist dictionary: {path}")
    for key, value in expected.items():
        actual = document.get(key)
        if type(actual) is not type(value) or actual != value:
            raise ValueError(f"{path}: {key} must be {value!r}, found {actual!r}")
    return document


def verify_bundle(directory, entries, binaries, version, arch):
    app = directory / APP
    app_contents = app / "Contents"
    provider_contents = app_contents / "Library/SystemExtensions" / f"{PROVIDER_ID}.systemextension" / "Contents"
    control = app_contents / "MacOS" / CONTROL
    provider = provider_contents / "MacOS" / PROVIDER
    for binary in (control, provider):
        if entries.get(binary.relative_to(directory)) != (True, sha256(binaries / binary.name)):
            raise ValueError(f"{binary}: expected an executable copy of the built program")
        if output_of("/usr/bin/lipo", "-archs", binary).split() != [arch]:
            raise ValueError(f"{binary}: expected exactly one {arch} Mach-O slice")
    libraries = output_of("/usr/bin/otool", "-L", provider).splitlines()[1:]
    if any(f"/{name}.framework/" in library for name in ("AppKit", "SystemExtensions") for library in libraries):
        raise ValueError("the DNS provider links a containing-application framework")
    if output_of(provider, "--version") != f"{PROVIDER} {version}":
        raise ValueError("the packaged DNS provider did not report the built version")

    version_fields = {"CFBundleVersion": version, "CFBundleShortVersionString": version,
                      "LSMinimumSystemVersion": MINIMUM_MACOS}
    require_plist(app_contents / "Info.plist", {
        **version_fields,
        "CFBundleIdentifier": APP_ID,
        "CFBundleExecutable": CONTROL,
        "CFBundlePackageType": "APPL",
        "NSPrincipalClass": "NSApplication",
        "GNUnetDNSProviderIdentifier": PROVIDER_ID,
        "GNUnetDNSProviderVersion": version,
    })
    require_plist(provider_contents / "Info.plist", {
        **version_fields,
        "CFBundleIdentifier": PROVIDER_ID,
        "CFBundleExecutable": PROVIDER,
        "CFBundlePackageType": "SYSX",
        "NetworkExtension": {
            "NEMachServiceName": f"{APP_GROUP}.dns-proxy.{version}",
            "NEProviderClasses": {"com.apple.networkextension.dns-proxy": "GNUnetDNSProxyProvider"},
        },
    })
    entitlements = {
        "com.apple.developer.networking.networkextension": ["dns-proxy-systemextension"],
        "com.apple.security.application-groups": [APP_GROUP],
    }
    install_key = "com.apple.developer.system-extension.install"
    require_plist(app.with_suffix(".entitlements"), {**entitlements, install_key: True})
    if install_key in require_plist(app.with_suffix(".provider.entitlements"), entitlements):
        raise ValueError("the DNS provider must not request the system-extension installation entitlement")


def package(target, destination):
    if ROOT / "target" not in destination.parents:
        raise ValueError("use a new output directory under target/")
    arch = require_native_host(target)
    revision = source_revision()
    destination.mkdir(parents=True)
    env = cargo_env()
    binaries, version = build(target, env)
    with TemporaryDirectory(dir=destination) as work:
        work = Path(work)
        staging = work / "package"
        run("cargo", "xtask", "bundle-dns-app", "--control-binary", binaries / CONTROL,
            "--provider-binary", binaries / PROVIDER, "--output", staging / APP, "--bundle-id", APP_ID,
            "--provider-id", PROVIDER_ID, "--app-group", APP_GROUP, "--version", version, env=env)
        run("cargo", "xtask", "stage-dns-app-licenses", "--output", staging, "--target", target, env=env)
        entries = snapshot(staging)
        for notice in ("LICENSE", "NOTICE.md", "THIRD_PARTY_LICENSES.txt"):
            if entries.get(Path(notice)) is None:
                raise ValueError(f"missing package notice: {notice}")
        verify_bundle(staging, entries, binaries, version, arch)
        archive = work / ARCHIVE
        unpacked = work / "unpacked"
        run("/usr/bin/ditto", "-c", "-k", "--norsrc", "--noqtn", staging, archive)
        run("/usr/bin/ditto", "-x", "-k", "--norsrc", "--noqtn", archive, unpacked)
        if snapshot(unpacked) != entries:
            raise ValueError("the ZIP did not preserve the package paths, bytes and executable modes")
        if source_revision() != revision:
            raise ValueError("source revision changed while building the unsigned package")
        receipt = {
            "schema": 1,
            "kind": "macos-dns-unsigned-package",
            "source_revision": revision,
            "target": target,
            "architecture": arch,
            "archive": {"name": archive.name, "bytes": archive.stat().st_size, "sha256": sha256(archive)},
        }
        report = work / RECEIPT
        report.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        archive.rename(destination / ARCHIVE)
        report.rename(destination / RECEIPT)
    print(f"Verified unsigned DNS application package: {destination / ARCHIVE}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=ARCHITECTURES, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory under target/ for the ZIP and receipt")
    options = parser.parse_args()
    try:
        package(options.target, options.output.resolve())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"macos-dns-app: {error}\n")


if __name__ == "__main__":
    main()
