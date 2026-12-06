#!/usr/bin/env python3
"""Prepare the pinned libquiche C ABI for the Linux QUIC reference build."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from reference.published_source import file_hash, file_ref, member_name, stream_hash
from rust_build.toolchain import rust_channel

VERSION = "0.30.1"
REVISION = "7ccccc7b7f4bd4ec6bc70219fdbe491024f5cb0b"
PACKAGE = f"quiche-{VERSION}"
ARCHIVE_URL = f"https://static.crates.io/crates/quiche/{PACKAGE}.crate"
ARCHIVE_SHA256 = "8ba5af7b73277657f07f47615a3440f6920bf1b747fecd7ca5e9957ff77c5b98"
ARCHIVE_MAX_BYTES = 16 * 1024 * 1024
RECEIPT = "quiche-result.json"
KIND = "linux-reference-libquiche"
LINKER_NAME = "libquiche.so"
# cdylib-link-lines uses the crate's major version as the Linux ELF SONAME.
SONAME = f"{LINKER_NAME}.{VERSION.split('.')[0]}"
FILES = {
    "archive": Path(PACKAGE + ".crate"),
    "lock": Path("source") / PACKAGE / "Cargo.lock",
    "header": Path("prefix/include/quiche.h"),
    "library": Path("prefix/lib") / SONAME,
    "pkg_config": Path("prefix/lib/pkgconfig/libquiche.pc"),
}
PKG_CONFIG = f"""prefix=${{pcfiledir}}/../..
libdir=${{prefix}}/lib
includedir=${{prefix}}/include

Name: libquiche
Description: quiche library
Version: {VERSION}
Libs: -L"${{libdir}}" -lquiche
Cflags: -I"${{includedir}}"
"""


def upstream():
    return {"version": VERSION, "revision": REVISION, "url": ARCHIVE_URL, "sha256": ARCHIVE_SHA256}


def linux_host():
    host = {"system": platform.system(), "machine": platform.machine()}
    if host["system"] != "Linux":
        raise ValueError("the private libquiche reference provider requires Linux")
    return host


def check_archive(archive):
    if archive.stat().st_size > ARCHIVE_MAX_BYTES or file_hash(archive) != ARCHIVE_SHA256:
        raise ValueError("quiche archive does not match the pinned crates.io package")


def extract_archive(archive, directory):
    names = set()
    with tarfile.open(archive, "r|gz") as package:
        for member in package:
            name = member_name(member, PACKAGE)
            if name in names or not (member.isdir() or member.isreg()):
                raise ValueError(f"unexpected quiche package entry: {name}")
            names.add(name)
            target = directory / member.name
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with package.extractfile(member) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)


def package_inputs(archive):
    """Read the identity, lock, and public header from the pinned package."""
    with tarfile.open(archive, "r:gz") as package:
        with package.extractfile(f"{PACKAGE}/.cargo_vcs_info.json") as source:
            vcs = json.load(source)
        if vcs["git"]["sha1"] != REVISION or vcs["git"].get("dirty") or vcs["path_in_vcs"] != "quiche":
            raise ValueError("published quiche crate does not match its pinned Git source")
        inputs = {}
        for name, relative in (("lock", "Cargo.lock"), ("header", "include/quiche.h")):
            with package.extractfile(f"{PACKAGE}/{relative}") as source:
                inputs[name] = stream_hash(source)
    return inputs


@dataclass(frozen=True)
class Provider:
    prefix: Path
    library: Path
    inputs: tuple
    library_sha256: str

    def stage(self, gnunet_prefix):
        target = gnunet_prefix.resolve(strict=True) / "lib" / self.library.name
        target.parent.mkdir(exist_ok=True)
        with self.library.open("rb") as source, target.open("xb") as destination:
            try:
                shutil.copyfileobj(source, destination)
                destination.flush()
                copied = file_ref(target)
                if copied["sha256"] != self.library_sha256:
                    raise ValueError("libquiche changed before it could be staged")
            except BaseException:
                target.unlink()
                raise
        return copied


def load_provider(receipt_path):
    host = linux_host()
    receipt_path = receipt_path.absolute()
    root = receipt_path.parent.resolve(strict=True)
    if receipt_path.name != RECEIPT or receipt_path.is_symlink():
        raise ValueError("expected the private libquiche provider receipt")
    receipt_path = root / RECEIPT
    receipt_ref = file_ref(receipt_path)
    report = json.loads(receipt_path.read_text(encoding="utf-8"))
    if (report.get("schema") != 1 or report.get("kind") != KIND or report.get("status") != "passed"
            or report.get("upstream") != upstream() or report.get("host") != host
            or report.get("soname") != SONAME):
        raise ValueError("incompatible libquiche provider receipt")
    artifacts = report.get("files")
    if not isinstance(artifacts, dict) or artifacts.keys() != FILES.keys():
        raise ValueError("incomplete libquiche provider receipt")
    for name, relative in FILES.items():
        path = root / relative
        if not path.is_file() or path.resolve() != path or file_ref(path) != artifacts[name]:
            raise ValueError(f"libquiche provider input changed: {name}")
    archive = root / FILES["archive"]
    if artifacts["archive"]["sha256"] != ARCHIVE_SHA256 or archive.stat().st_size > ARCHIVE_MAX_BYTES:
        raise ValueError("libquiche provider archive differs from the pin")
    for name, expected in package_inputs(archive).items():
        if artifacts[name]["sha256"] != expected:
            raise ValueError(f"libquiche provider input differs from the pinned archive: {name}")
    prefix, library = root / "prefix", root / FILES["library"]
    alias = library.with_name(LINKER_NAME)
    if not alias.is_symlink() or alias.readlink() != Path(SONAME):
        raise ValueError("libquiche link name does not resolve to the pinned provider")
    if (root / FILES["pkg_config"]).read_text(encoding="utf-8") != PKG_CONFIG:
        raise ValueError("libquiche pkg-config metadata differs from the expected layout")
    return Provider(prefix, library, (receipt_ref, *artifacts.values()), artifacts["library"]["sha256"])


def build_environment(output, jobs):
    # Keep toolchain and proxy discovery, but exclude inherited Cargo flags and BoringSSL overrides.
    pass_through = ("PATH", "HOME", "RUSTUP_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
                    "https_proxy", "http_proxy", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
    env = {name: os.environ[name] for name in pass_through if name in os.environ}
    return dict(env, LC_ALL="C", CARGO_HOME=str(output / "cargo"), CARGO_TARGET_DIR=str(output / "target"),
                CARGO_BUILD_JOBS=str(jobs), CMAKE_BUILD_PARALLEL_LEVEL=str(jobs),
                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")


def run(output, commands, env, name, argv, timeout):
    argv = list(map(str, argv))
    log = output / (name + ".log")
    with log.open("wb") as stream, subprocess.Popen(
        argv, cwd=output, env=env, stdin=subprocess.DEVNULL, stdout=stream,
        stderr=subprocess.STDOUT, start_new_session=True,
    ) as child:
        try:
            exit_code = child.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    commands.append({"name": name, "argv": argv, "log": file_ref(log), "exit_code": exit_code})
    if exit_code:
        raise ValueError(f"quiche {name} failed with exit status {exit_code}; see {log}")
    return log


def build_provider(output, archive, jobs):
    host = linux_host()
    if not 1 <= jobs <= 8:
        raise ValueError("the reference libquiche build supports 1 to 8 jobs")
    output = output.absolute()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    output = output.resolve()
    env = build_environment(output, jobs)
    report = {"schema": 1, "kind": KIND, "status": "failed", "host": host,
              "upstream": upstream(), "soname": SONAME, "commands": []}

    def record(name, command, timeout=30):
        return run(output, report["commands"], env, name, command, timeout)

    try:
        packaged = output / FILES["archive"]
        if archive is None:
            record("download", ["curl", "--disable", "--fail", "--location", "--proto", "=https",
                                "--proto-redir", "=https", "--max-filesize", ARCHIVE_MAX_BYTES,
                                "--connect-timeout", 10, "--max-time", 90, "--output", packaged,
                                ARCHIVE_URL], timeout=100)
        else:
            check_archive(archive)
            shutil.copyfile(archive, packaged)
        check_archive(packaged)
        expected = package_inputs(packaged)
        extract_archive(packaged, output / "source")
        source = output / "source" / PACKAGE
        channel = rust_channel(TOOLS.parent)
        rustup = ["rustup", "run", channel]
        version_log = record("rustc-version", [*rustup, "rustc", "-vV"])
        target = re.findall(r"^host: ([A-Za-z0-9_-]+)$", version_log.read_text(encoding="utf-8"), re.MULTILINE)
        if len(target) != 1 or "-linux-" not in target[0]:
            raise ValueError("cannot determine the native Linux Rust target")
        report["toolchain"] = {"channel": channel, "target": target[0]}
        cargo = [*rustup, "cargo"]
        manifest = ["--manifest-path", source / "Cargo.toml", "--target", target[0]]
        record("cargo-fetch", [*cargo, "fetch", *manifest, "--locked"], timeout=300)
        record("cargo-build", [*cargo, "build", *manifest, "--frozen", "--release", "--lib",
                               "--features", "ffi", "--jobs", jobs], timeout=1200)
        binary = output / "target" / target[0] / "release" / LINKER_NAME
        dynamic = record("dynamic-section", ["readelf", "-d", binary]).read_text(encoding="utf-8")
        if re.findall(r"\(SONAME\).*\[([^\]\n]+)\]", dynamic) != [SONAME]:
            raise ValueError("built libquiche has an unexpected ELF SONAME")
        header = output / FILES["header"]
        header.parent.mkdir(parents=True)
        shutil.copyfile(source / "include/quiche.h", header)
        library = output / FILES["library"]
        library.parent.mkdir()
        shutil.copy2(binary, library)
        library.with_name(LINKER_NAME).symlink_to(SONAME)
        metadata = output / FILES["pkg_config"]
        metadata.parent.mkdir()
        metadata.write_text(PKG_CONFIG, encoding="utf-8")
        report["files"] = {name: file_ref(output / path) for name, path in FILES.items()}
        for name, digest in expected.items():
            if report["files"][name]["sha256"] != digest:
                raise ValueError(f"quiche build changed the packaged {name}")
        report["status"] = "passed"
    except Exception as error:
        report["failure"] = f"{type(error).__name__}: {error}"
    path = output / RECEIPT
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "receipt": str(path), "failure": report.get("failure")}))
    return 0 if report["status"] == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new private build directory")
    parser.add_argument("--archive", type=Path, help="use the pinned .crate from this path")
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    try:
        return build_provider(args.output, args.archive, args.jobs)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    sys.exit(main())
