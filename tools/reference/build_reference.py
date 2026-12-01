#!/usr/bin/env python3
"""Build normal GNUnet STATISTICS programs, with optional pinned Git actors.

This is an external test reference, never a production Rust FFI backend. The
Meson build graph is unchanged; selecting executable targets builds their normal
upstream library dependencies. Staging copies official build outputs and
generated default configuration files without rewriting them.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference_policy import POLICY, published_target, reference_target

TAG, REVISION = reference_target()
GIT_BUILD = "unmodified-official-c-reference-build"
PUBLISHED_BUILD = "unmodified-signed-gnu-c-reference-build"


@dataclass(frozen=True)
class Executable:
    build_path: str
    install_dir: str


@dataclass(frozen=True)
class OptionalActors:
    executables: dict[str, Executable]
    libraries: tuple[tuple[str, str], ...] = ()
    generated_config: str | None = None


LIBEXEC = "lib/gnunet/libexec"
NAT_LIBRARY = ("src/service/nat", "libgnunetnatnew")
NAT_AUTO_LIBRARIES = (NAT_LIBRARY, ("src/service/nat-auto", "libgnunetnatauto"))
STATISTICS_TARGETS = {
    "client": Executable("src/cli/statistics/gnunet-statistics", "bin"),
    "service": Executable("src/service/statistics/gnunet-service-statistics", LIBEXEC),
}
OPTIONAL_ACTORS = {
    "arm": OptionalActors({
        "client": Executable("src/cli/arm/gnunet-arm", "bin"),
        "service": Executable("src/service/arm/gnunet-service-arm", LIBEXEC),
    }, (("src/service/arm", "libgnunetarm"),), "src/service/arm/arm.conf"),
    "nat": OptionalActors({
        "client": Executable("src/cli/nat/gnunet-nat", "bin"),
        "service": Executable("src/service/nat/gnunet-service-nat", LIBEXEC),
    }, (NAT_LIBRARY,), "src/service/nat/nat.conf"),
    "nat_test": OptionalActors({
        "client": Executable("src/cli/nat-auto/gnunet-nat-auto", "bin"),
        "service": Executable("src/cli/nat-auto/gnunet-nat-server", "bin"),
    }, NAT_AUTO_LIBRARIES, "src/service/nat-auto/nat-auto.conf"),
    "nat_auto": OptionalActors({
        "service": Executable("src/service/nat-auto/gnunet-service-nat-auto", LIBEXEC),
    }, NAT_AUTO_LIBRARIES, "src/service/nat-auto/nat-auto.conf"),
    # Both executables link only the util library, which is already staged.
    "resolver": OptionalActors({
        "client": Executable("src/cli/util/gnunet-resolver", "bin"),
        "service": Executable("src/service/util/gnunet-service-resolver", LIBEXEC),
    }, generated_config="src/service/util/resolver.conf"),
}


def sha256(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def source_state(source):
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    tag = subprocess.check_output(["git", "-C", str(source), "rev-parse", TAG + "^{}"], text=True).strip()
    if revision != REVISION or tag != REVISION:
        raise ValueError("reference HEAD and release tag must resolve to the pinned revision")
    subprocess.run(["git", "-C", str(source), "diff", "--quiet", "--ignore-submodules=none", "HEAD", "--"], check=True)
    entries = subprocess.check_output(["git", "-C", str(source), "ls-files", "--stage", "-z"]).decode().split("\0")
    paths = {}
    for entry in entries:
        if entry:
            metadata, name = entry.split("\t", 1)
            paths[name] = metadata.split()
    digest = hashlib.sha256()
    files = 0
    gitlinks = []
    for name in sorted(paths):
        path = source / name
        if paths[name][0] == "160000":
            data = ("gitlink:" + paths[name][1]).encode()
            gitlinks.append({"path": name, "commit": paths[name][1]})
        elif path.is_symlink():
            data = os.readlink(path).encode()
        elif path.is_file():
            data = path.read_bytes()
        else:
            raise ValueError("tracked reference input is absent: " + name)
        encoded = name.encode()
        digest.update(len(encoded).to_bytes(8, "big") + encoded + len(data).to_bytes(8, "big") + data)
        files += 1
    return {"revision": revision, "tag": TAG, "tracked_files": files,
            "tracked_input_sha256": digest.hexdigest(), "gitlinks": gitlinks, "tracked_sources_clean": True}


def recorded_source_state(receipt):
    source = Path(receipt["source"])
    if receipt["kind"] == GIT_BUILD and "published_inputs" not in receipt:
        return source_state(source)
    if receipt["kind"] == PUBLISHED_BUILD:
        import published_source

        return published_source.source_state(source, receipt["published_inputs"])
    raise ValueError("unknown official C build source")


def check_reference_config(path, version):
    macro = f'#define PACKAGE_VERSION "{version}"'
    definitions = [line for line in path.read_text(encoding="utf-8").splitlines()
                   if line.startswith("#define PACKAGE_VERSION ")]
    if definitions != [macro]:
        raise ValueError("generated C configuration does not identify the reference version")


def run_logged(output, name, argv, env, timeout=1200):
    log = output / (name + ".log")
    started = time.monotonic()
    with log.open("wb") as stream:
        process = subprocess.run(argv, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, timeout=timeout)
    row = {"name": name, "argv": [str(value) for value in argv], "exit_code": process.returncode,
           "elapsed_seconds": round(time.monotonic() - started, 6), "log": str(log), "log_sha256": sha256(log)}
    return row


def stage_executables(build, prefix, targets):
    records = {}
    for name, executable in targets.items():
        original = build / executable.build_path
        if not original.is_file() or not os.access(original, os.X_OK):
            raise ValueError("required reference binary missing: " + str(original))
        target = prefix / executable.install_dir / original.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, target)
        staged_digest = sha256(target)
        if sha256(original) != staged_digest:
            raise ValueError("staged executable changed")
        records[name] = {"path": str(target), "built_path": str(original), "sha256": staged_digest}
    return records


def stage_libraries(build, prefix, families):
    library_files = []
    for directory, stem in families:
        start = len(library_files)
        for original in sorted((build / directory).glob(stem + ".*")):
            if not original.is_file() or not (".so" in original.name or original.name.endswith(".dylib")):
                continue
            target = prefix / "lib" / original.name
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                if not original.is_symlink() or target.readlink() != original.readlink():
                    raise ValueError(f"conflicting reference library link: {target}")
            elif target.exists():
                if original.is_symlink() or sha256(target) != sha256(original):
                    raise ValueError(f"conflicting reference library: {target}")
            else:
                shutil.copy2(original, target, follow_symlinks=False)
            library_files.append({"path": str(target), "symlink": target.is_symlink()})
        if len(library_files) == start:
            raise ValueError("normal reference shared library was not built: " + stem)
    for row in library_files:
        row["sha256"] = sha256(row["path"])
    return library_files


def stage_outputs(build, prefix):
    prefix.mkdir(parents=True, exist_ok=False)
    records = stage_executables(build, prefix, STATISTICS_TARGETS)
    library_files = stage_libraries(build, prefix, (("src/lib/util", "libgnunetutil"),
                                                   ("src/service/statistics", "libgnunetstatistics")))
    defaults = prefix / "share/gnunet/config.d"
    defaults.mkdir(parents=True)
    configurations = []
    for relative in ("src/lib/util/util.conf", "src/service/statistics/statistics.conf"):
        original = build / relative
        target = defaults / original.name
        shutil.copy2(original, target)
        configurations.append({"path": str(target), "sha256": sha256(target)})
    return records, library_files, configurations


def stage_optional_outputs(build, prefix, name):
    actors = OPTIONAL_ACTORS[name]
    staged = {"artifacts": stage_executables(build, prefix, actors.executables),
              "libraries": stage_libraries(build, prefix, actors.libraries)}
    if actors.generated_config is not None:
        # Optional runners use private settings without changing installed defaults.
        generated = build / actors.generated_config
        staged["generated_default_configuration"] = {"path": str(generated), "sha256": sha256(generated)}
    return staged


def build_reference(args):
    published = args.published_inputs is not None
    source = None if published else args.source.resolve()
    output, prefix = args.output.resolve(), args.prefix.resolve()
    if output.exists() or prefix.exists():
        raise ValueError("output and staging prefix must both be new directories")
    output.mkdir(parents=True)
    build = output / "build"
    report = {"schema": 1, "kind": PUBLISHED_BUILD if published else GIT_BUILD, "status": "failed",
              "builder_sha256": sha256(__file__),
              "source": str(source) if source is not None else None,
              "prefix": str(prefix), "build": str(build), "commands": [],
              "host": {"system": platform.system(), "machine": platform.machine()},
              "scope": "Full upstream STATISTICS executables and normal util/statistics shared libraries; other GNUnet services are not built by this target selection."}
    optional = [name for name in OPTIONAL_ACTORS if getattr(args, f"with_{name}")]
    if optional:
        names = ", ".join(name.replace("_", "-").upper() for name in ("statistics", *optional[:-1]))
        last = optional[-1].replace("_", "-").upper()
        report["scope"] = f"Full upstream {names} and {last} executables and their normal shared libraries."
    try:
        policy_sha256 = sha256(POLICY)
        if published:
            import published_source

            source, inputs = published_source.stage(args.published_inputs.resolve(), output)
            report.update(source=str(source), published_inputs=inputs,
                          published_verifier_sha256=sha256(published_source.__file__))
        elif reference_target() != (TAG, REVISION):
            raise ValueError("reference policy changed before building")
        report["reference_policy_sha256"] = policy_sha256
        report["upstream"] = recorded_source_state(report)
        env = dict(os.environ)
        if args.deps_prefix:
            dependencies = args.deps_prefix.resolve()
            pkgconfig = str(dependencies / "lib/pkgconfig")
            env["PKG_CONFIG_PATH"] = pkgconfig + (os.pathsep + env["PKG_CONFIG_PATH"] if env.get("PKG_CONFIG_PATH") else "")
            env["CPPFLAGS"] = "-I" + str(dependencies / "include") + " " + env.get("CPPFLAGS", "")
            env["LDFLAGS"] = "-L" + str(dependencies / "lib") + " " + env.get("LDFLAGS", "")
        report["build_environment"] = {name: env[name] for name in ("CC", "CFLAGS", "CPPFLAGS", "LDFLAGS", "PKG_CONFIG_PATH") if name in env}
        report["tool_versions"] = []
        for name, command in (("meson-version", [str(args.meson), "--version"]),
                              ("compiler-version", [*shlex.split(env.get("CC", "cc")), "--version"])):
            row = run_logged(output, name, command, env, timeout=30)
            report["tool_versions"].append(row)
            if row["exit_code"]:
                raise ValueError("cannot record actual build tool version: " + name)
        setup = [str(args.meson), "setup", str(build), str(source), "--prefix=" + str(prefix), "--libdir=lib",
                 "--buildtype=debugoptimized", "-Ddisable-autostart=true", "-Dexclude-manpages=true",
                 "-Dinstall-rpath=true", "-Dtestbed=false", "-Dexperimental=false"]
        if published:
            setup.append("--wrap-mode=nodownload")
        if args.ninja:
            env["NINJA"] = str(args.ninja.resolve())
        compile_targets = [Path(executable.build_path).name for executable in STATISTICS_TARGETS.values()]
        for name in optional:
            compile_targets.extend(Path(executable.build_path).name for executable in OPTIONAL_ACTORS[name].executables.values())
        compile_command = [str(args.meson), "compile", "-C", str(build), "-j", str(args.jobs), *compile_targets]
        for name, command in (("meson-setup", setup), ("meson-build", compile_command)):
            row = run_logged(output, name, command, env)
            report["commands"].append(row)
            if row["exit_code"]:
                raise ValueError("reference command failed: " + name + "; see " + row["log"])
        generated = build / "gnunet_private_config.h"
        version = report["upstream"]["version"] if published else TAG.removeprefix("v")
        check_reference_config(generated, version)
        report["artifacts"], report["libraries"], report["default_configurations"] = stage_outputs(build, prefix)
        for name in optional:
            report[name] = stage_optional_outputs(build, prefix, name)
        report["generated_config"] = {"path": str(generated), "sha256": sha256(generated)}
        report["source_unchanged"] = recorded_source_state(report) == report["upstream"]
        if not report["source_unchanged"] or sha256(POLICY) != policy_sha256:
            raise ValueError("reference source or compatibility policy changed during build")
        report["runtime_environment"] = {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": str(prefix / "lib"), "DYLD_LIBRARY_PATH": str(prefix / "lib")}
        report["status"] = "passed"
    except Exception as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        save(output / "build-result.json", report)
    print(json.dumps({"status": report["status"], "receipt": str(output / "build-result.json"), "failure": report.get("failure")}))
    return 0 if report["status"] == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print-target", choices=("release", "revision", "archive", "signature", "signing-key"))
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--source", type=Path, help="unmodified checkout of the pinned C comparison tag")
    sources.add_argument("--published-inputs", type=Path, help="directory with the GNU archive, detached signature and release-key.asc")
    for name in OPTIONAL_ACTORS:
        profile = name.replace("_", "-")
        parser.add_argument(f"--with-{profile}", action="store_true",
                            help=f"also build normal {profile.upper()} programs from the pinned Git source")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--prefix", type=Path)
    parser.add_argument("--deps-prefix", type=Path)
    parser.add_argument("--meson", default=shutil.which("meson") or "meson", type=Path)
    parser.add_argument("--ninja", type=Path)
    parser.add_argument("--jobs", default=4, type=int)
    args = parser.parse_args()
    for name in OPTIONAL_ACTORS:
        if getattr(args, f"with_{name}") and (args.source is None or args.print_target):
            parser.error(f"--with-{name.replace('_', '-')} requires a pinned Git source build with --source")
    if args.print_target:
        if args.print_target in ("release", "revision"):
            print(TAG if args.print_target == "release" else REVISION)
        else:
            print(getattr(published_target(), args.print_target.replace("-", "_")))
        return 0
    if None in (args.output, args.prefix) or (args.source is None and args.published_inputs is None):
        parser.error("choose --source or --published-inputs and specify --output and --prefix")
    if not 1 <= args.jobs <= 64:
        parser.error("--jobs must be 1..64")
    return build_reference(args)


if __name__ == "__main__":
    raise SystemExit(main())
