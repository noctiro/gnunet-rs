#!/usr/bin/env python3
"""Build fixed reference-only C libraries in a private POSIX prefix.

Does not invoke brew install, sudo or a global Python installer. Existing
compiler/system development dependencies remain externally supplied. Meson and
Ninja come from a private wheel environment or an explicit native tool pair.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tarfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference.build_process import run_build_command

PACKAGES = (
    (
        "libsodium-1.0.22",
        "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349",
        ("https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz",),
    ),
    (
        "jansson-2.15.1",
        "0c7114dc0b2d22a670724a1f95922029d7077c19dbf79a584cb8084d2f267f2f",
        ("https://github.com/akheron/jansson/releases/download/v2.15.1/jansson-2.15.1.tar.gz",),
    ),
    (
        "libmicrohttpd-1.0.10",
        "04bfe8ef75db7d629a33de767599765cecadc56274a39822d5d081030d577685",
        (
            "https://mirrors.kernel.org/gnu/libmicrohttpd/libmicrohttpd-1.0.10.tar.gz",
            "https://ftpmirror.gnu.org/libmicrohttpd/libmicrohttpd-1.0.10.tar.gz",
            "https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-1.0.10.tar.gz",
        ),
    ),
)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unpack(path, target):
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if Path(member.name).is_absolute() or ".." in Path(member.name).parts:
                raise ValueError("archive path escapes the private build tree")
            if member.issym() or member.islnk():
                if Path(member.linkname).is_absolute() or ".." in Path(member.linkname).parts:
                    raise ValueError("archive link escapes the private build tree")
        archive.extractall(target)


def download(package, expected, urls, archive, run):
    if not archive.is_symlink() and archive.is_file() and digest(archive) == expected:
        return {"name": package, "archive_sha256": expected}
    archive.unlink(missing_ok=True)
    for attempt, url in enumerate(urls, start=1):
        name = f"{package}-download-{attempt}"
        # GitHub's release CDN can return HTTP 618 for a rejected redirect.
        # curl's default transient status list does not retry that response.
        if run(name, ["curl", "--fail", "--location", "--proto", "=https",
                      "--proto-redir", "=https", "--connect-timeout", "10", "--max-time", "60",
                      "--retry", "2", "--retry-all-errors", "--retry-max-time", "60",
                      "--output", str(archive), url], check=False):
            archive.unlink(missing_ok=True)
            continue
        observed = digest(archive)
        if observed != expected:
            archive.unlink()
            raise ValueError("download checksum mismatch: " + package)
        return {"name": package, "url": url, "archive_sha256": observed}
    raise ValueError(f"all download sources failed for {package}")


def executable(path):
    path = path.absolute()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"build tool is not an executable file: {path}")
    return path


def bootstrap(output, jobs, *, downloads=None, meson=None, ninja=None):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    prefix, venv = output / "prefix", output / "venv"
    system = platform.system()
    report = {"schema": 1, "kind": "isolated-reference-c-dependencies", "status": "failed", "packages": [], "commands": [],
              "prefix": str(prefix),
              "host": {"system": system, "machine": platform.machine()}, "global_installation": False}

    def run(name, command, cwd=None, *, check=True, timeout=900):
        log = output / (name + ".log")
        started = time.monotonic()
        with log.open("wb") as stream:
            exit_code = run_build_command(command, cwd=cwd, stdout=stream, timeout=timeout)
        row = {"name": name, "argv": [str(arg) for arg in command], "cwd": str(cwd) if cwd else None,
               "exit_code": exit_code, "elapsed_seconds": round(time.monotonic() - started, 6), "log": log.name, "log_sha256": digest(log)}
        report["commands"].append(row)
        if check and exit_code:
            raise ValueError("dependency command failed: " + name + "; see " + str(log))
        return exit_code
    try:
        if system not in ("Darwin", "Linux", "FreeBSD"):
            raise ValueError("the reference bootstrap supports macOS, Linux and FreeBSD")
        if (meson is None) != (ninja is None) or (system == "FreeBSD" and meson is None):
            raise ValueError("specify both --meson and --ninja; a native pair is required on FreeBSD")

        make = "make"
        if system == "FreeBSD":
            gmake = shutil.which("gmake")
            if gmake is None:
                raise ValueError("FreeBSD reference dependencies require GNU make (gmake)")
            make = str(executable(Path(gmake)))

        if meson is None:
            requirements = Path(__file__).resolve().with_name("requirements-build.txt")
            report["build_tools_requirements"] = {"path": str(requirements), "sha256": digest(requirements)}
            report.update(meson=str(venv / "bin/meson"), ninja=str(venv / "bin/ninja"))
            run("python-venv", [sys.executable, "-m", "venv", str(venv)])
            run("build-tools", [str(venv / "bin/python"), "-m", "pip", "install", "--disable-pip-version-check",
                                "--require-hashes", "--only-binary=:all:", "--no-deps", "--requirement", str(requirements)])
        else:
            native = {name: executable(path) for name, path in (("meson", meson), ("ninja", ninja))}
            report["native_build_tools"] = {name: {"path": str(path), "sha256": digest(path)}
                                            for name, path in native.items()}
            for name, path in native.items():
                report[name] = str(path)
                run(f"{name}-version", [str(path), "--version"], timeout=30)

        downloads = output / "downloads" if downloads is None else downloads.resolve()
        downloads.mkdir(parents=True, exist_ok=True)
        for package, expected, urls in PACKAGES:
            archive = downloads / (package + ".tar.gz")
            report["packages"].append(download(package, expected, urls, archive, run))
            unpack(archive, output)
            source = output / package
            configure = ["./configure", "--prefix=" + str(prefix), "--enable-shared", "--disable-static"]
            if system == "Darwin" and package.startswith("libsodium-"):
                # 1.0.22 leaks the executable's -pie flag into dylib links.
                configure.append("--disable-pie")
            if package.startswith("libmicrohttpd-"):
                configure += ["--disable-doc", "--disable-examples"]
            run(package + "-configure", configure, source)
            run(package + "-compile", [make, "-j", str(jobs)], source)
            run(package + "-install", [make, "install"], source)
        report["pkg_config_files"] = [{"path": str(path), "sha256": digest(path)} for path in sorted((prefix / "lib/pkgconfig").glob("*.pc"))]
        for name in ("libsodium.pc", "jansson.pc", "libmicrohttpd.pc"):
            if not (prefix / "lib/pkgconfig" / name).is_file():
                raise ValueError("installed dependency metadata missing: " + name)
        report["status"] = "passed"
    except Exception as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        (output / "dependency-result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "receipt": str(output / "dependency-result.json"), "failure": report.get("failure")}))
    return 0 if report["status"] == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new private build directory")
    parser.add_argument("--downloads", type=Path, help="reuse SHA-256-verified source archives in this directory")
    parser.add_argument("--jobs", default=4, type=int)
    parser.add_argument("--meson", type=Path, help="existing native Meson executable; requires --ninja")
    parser.add_argument("--ninja", type=Path, help="existing native Ninja executable; requires --meson")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64:
        parser.error("--jobs must be 1..64")
    return bootstrap(args.output, args.jobs, downloads=args.downloads, meson=args.meson, ninja=args.ninja)


if __name__ == "__main__":
    raise SystemExit(main())
