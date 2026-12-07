#!/usr/bin/env python3
"""Build normal GNUnet reference programs from a pinned tag or signed release.

This is an external test reference, never a production Rust FFI backend. The
Meson build graph is unchanged; selecting targets builds their normal upstream
dependencies. Staging copies official build outputs and
generated default configuration files without rewriting them.
"""
import argparse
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
from reference import build_targets, layout
from reference.build_process import run_build_command
from reference.build_targets import (BUILD_TYPES, DEFAULT_BUILD_TYPE, OPTIONAL_ACTORS, PLUGIN_DIR, QUIC_PROFILE, STATISTICS_CONFIGS,
                                     STATISTICS_LIBRARIES, STATISTICS_TARGETS, build_commands, meson_compile, meson_setup,
                                     profile_targets)
from reference.layout import CONFIG_HEADER, HELLO_LIBRARY
from reference.policy import POLICY, published_target, reference_target

TAG, REVISION = reference_target()
GIT_BUILD = "unmodified-official-c-reference-build"
PUBLISHED_BUILD = "unmodified-signed-gnu-c-reference-build"
BUILD_ORIGINS = {"pinned": GIT_BUILD, "published": PUBLISHED_BUILD}
QUALIFICATION_PROFILES = ("resolver",)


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


def reference_version(receipt):
    upstream = receipt["upstream"]
    if receipt["kind"] == GIT_BUILD:
        return upstream["tag"].removeprefix("v")
    if receipt["kind"] == PUBLISHED_BUILD:
        return upstream["version"]
    raise ValueError("unknown official C build source")


def check_reference_config(path, version):
    macro = f'#define PACKAGE_VERSION "{version}"'
    definitions = [line for line in path.read_text(encoding="utf-8").splitlines()
                   if line.startswith("#define PACKAGE_VERSION ")]
    if definitions != [macro]:
        raise ValueError("generated C configuration does not identify the reference version")


def loader_environment(prefix):
    libraries = str(Path(prefix) / "lib")
    return {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": libraries, "DYLD_LIBRARY_PATH": libraries}


def meson_environment(dependencies, ninja, *, quiche=None):
    env = dict(os.environ)
    if dependencies:
        deps = dependencies.resolve()
        for name, value, separator in (
                ("PKG_CONFIG_PATH", str(deps / "lib/pkgconfig"), os.pathsep),
                ("CPPFLAGS", shlex.quote("-I" + str(deps / "include")), " "),
                ("LDFLAGS", shlex.quote("-L" + str(deps / "lib")), " ")):
            env[name] = separator.join(filter(None, (value, env.get(name))))
    if quiche is not None:
        pkg_config = str(quiche.prefix / "lib/pkgconfig")
        env["PKG_CONFIG_PATH"] = os.pathsep.join(filter(None, (pkg_config, env.get("PKG_CONFIG_PATH"))))
    if ninja:
        env["NINJA"] = str(ninja.resolve())
    recorded = {name: env[name] for name in ("CC", "CFLAGS", "CPPFLAGS", "LDFLAGS", "PKG_CONFIG_PATH") if name in env}
    return env, recorded


def run_logged(output, name, argv, env, timeout=1200):
    log = output / (name + ".log")
    started = time.monotonic()
    with log.open("wb") as stream:
        exit_code = run_build_command(argv, env=env, stdout=stream, timeout=timeout)
    row = {"name": name, "argv": [str(value) for value in argv], "exit_code": exit_code,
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
        if not target.exists():
            shutil.copy2(original, target)
        staged_digest = sha256(target)
        if sha256(original) != staged_digest:
            raise ValueError("staged executable changed")
        records[name] = {"path": str(target), "built_path": str(original), "sha256": staged_digest}
    return records


def library_pairs(build, prefix, families):
    for directory, stem in families:
        libraries = sorted(path for path in (build / directory).glob(stem + ".*")
                           if path.is_file() and (".so" in path.suffixes or path.suffix == ".dylib"))
        if not libraries:
            raise ValueError("normal reference shared library was not built: " + stem)
        for original in libraries:
            yield original, prefix / "lib" / original.name


def stage_libraries(build, prefix, families):
    return stage_linked_files(library_pairs(build, prefix, families))


def plugin_pairs(build, prefix, targets):
    for target in targets:
        directory, name = (build / target).parent, Path(target).name
        candidates = [directory / f"lib{name}{suffix}" for suffix in (".so", ".dylib")]
        modules = [path for path in candidates if path.is_file()]
        if len(modules) != 1 or modules[0].is_symlink():
            raise ValueError(f"expected one built reference plugin: {target}")
        original, = modules
        yield original, prefix / PLUGIN_DIR / original.name


def stage_linked_files(pairs):
    records = []
    for original, target in pairs:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            if not original.is_symlink() or target.readlink() != original.readlink():
                raise ValueError(f"conflicting reference library link: {target}")
        elif target.exists():
            if original.is_symlink() or sha256(target) != sha256(original):
                raise ValueError(f"conflicting reference library: {target}")
        else:
            shutil.copy2(original, target, follow_symlinks=False)
        records.append({"path": str(target), "symlink": target.is_symlink()})
    for row in records:
        row["sha256"] = sha256(row["path"])
    return records


def config_pairs(build, prefix, configs):
    for relative in configs:
        original = build / relative
        yield original, prefix / "share/gnunet/config.d" / original.name


def stage_configurations(build, prefix, configs):
    configurations = []
    for original, target in config_pairs(build, prefix, configs):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, target)
        configurations.append({"path": str(target), "sha256": sha256(target)})
    return configurations


def stage_optional_outputs(build, prefix, name):
    actors = OPTIONAL_ACTORS[name]
    # Bind generated configuration inputs in the Meson tree at their original paths.
    return {"artifacts": stage_executables(build, prefix, actors.executables),
            "libraries": stage_libraries(build, prefix, actors.libraries),
            "plugins": stage_linked_files(plugin_pairs(build, prefix, actors.plugins)),
            "generated_configurations": [{"path": str(build / config), "sha256": sha256(build / config)}
                                         for config in actors.generated_configs]}


def verify_quiche_link(output, executable, library, prefix):
    env = {**os.environ, **loader_environment(prefix), "LC_ALL": "C"}
    row = run_logged(output, "quiche-link", ["ldd", executable], env, timeout=30)
    linked = []
    for line in Path(row["log"]).read_text().splitlines():
        name, separator, target = line.strip().partition(" => ")
        if name == library.name and separator:
            linked.append(Path(target.rsplit(" (0x", 1)[0]))
    if row["exit_code"] or linked != [library]:
        raise ValueError(f"the C QUIC communicator did not resolve the staged libquiche; see {row['log']}")
    return row


def verify_build_inputs(report):
    if (recorded_source_state(report) != report["upstream"] or sha256(POLICY) != report["reference_policy_sha256"]
            or sha256(build_targets.__file__) != report["build_targets_sha256"]
            or sha256(layout.__file__) != report["build_layout_sha256"]):
        raise ValueError("reference source, target selection or compatibility policy changed during build")


def build_scope(profiles):
    scope = "Upstream STATISTICS executables and their normal shared libraries."
    if profiles:
        names = ", ".join(name.replace("_", "-") for name in profiles)
        scope += f" Additional build profiles: {names}."
    return scope


def require_command(row):
    if row["exit_code"]:
        raise ValueError("reference command failed: " + row["name"] + "; see " + row["log"])


def stage_build(report, build, prefix, profiles):
    generated = build / CONFIG_HEADER
    check_reference_config(generated, reference_version(report))
    prefix.mkdir(parents=True, exist_ok=False)
    report["artifacts"] = stage_executables(build, prefix, STATISTICS_TARGETS)
    report["libraries"] = stage_libraries(build, prefix, STATISTICS_LIBRARIES)
    report["default_configurations"] = stage_configurations(build, prefix, STATISTICS_CONFIGS)
    for name in profiles:
        report[name] = stage_optional_outputs(build, prefix, name)
    report["generated_config"] = {"path": str(generated), "sha256": sha256(generated)}


def mark_built(report, prefix):
    verify_build_inputs(report)
    report.update(source_unchanged=True, runtime_environment=loader_environment(prefix), status="passed")


def compile_profiles(output, meson, build, jobs, profiles, env):
    return run_logged(output, "meson-build", meson_compile(meson, build, jobs, profile_targets(profiles)), env)


def prepare_hello_build(output, report, meson, build, jobs, env, profiles):
    if report["status"] == "passed" and any(HELLO_LIBRARY in OPTIONAL_ACTORS[name].libraries for name in profiles):
        return build
    if report["status"] != "passed":
        verify_build_inputs(report)
    # A successful named target builds both libraries consumed by the oracle.
    row = run_logged(output, "meson-hello", meson_compile(meson, build, jobs, ("gnunethello",)), env)
    if row["exit_code"]:
        raise ValueError("HELLO target failed; see " + row["log"])
    check_reference_config(build / CONFIG_HEADER, reference_version(report))
    verify_build_inputs(report)
    return build


def build_reference(*, output, prefix, meson, ninja, jobs, deps_prefix, source=None, published_inputs=None, profiles=(),
                    build_type=DEFAULT_BUILD_TYPE, quiche_provider=None, prepare_hello=False, recover_qualification=False):
    if (source is None) == (published_inputs is None):
        raise ValueError("choose exactly one official C source")
    selected = frozenset(profiles)
    if not 1 <= jobs <= 64 or not selected.issubset(OPTIONAL_ACTORS):
        raise ValueError("invalid reference build jobs or profiles")
    if build_type not in BUILD_TYPES:
        raise ValueError(f"unsupported C reference build type: {build_type}")
    experimental = QUIC_PROFILE in selected
    if experimental != (quiche_provider is not None):
        raise ValueError("the peer-quic profile and its libquiche provider receipt must be selected together")
    if recover_qualification and (experimental or selected.issubset(QUALIFICATION_PROFILES)):
        raise ValueError("qualification recovery requires a larger nonexperimental daemon build")
    published = published_inputs is not None
    if prepare_hello and published:
        raise ValueError("the HELLO oracle requires a pinned checkout")
    source = None if published else source.resolve()
    output, prefix = output.resolve(), prefix.resolve()
    protected = [path.resolve() for path in (source, published_inputs, deps_prefix) if path is not None]
    if quiche_provider is not None:
        quiche_provider = quiche_provider.resolve(strict=True)
        protected.append(quiche_provider.parent)
    def overlaps(left, right):
        return left.is_relative_to(right) or right.is_relative_to(left)
    if overlaps(output, prefix) or any(overlaps(dest, path) for dest in (output, prefix) for path in protected):
        raise ValueError("build output and staging prefix must be disjoint from each other and the inputs")
    if output.exists() or prefix.exists():
        raise ValueError("output and staging prefix must both be new directories")
    output.mkdir(parents=True)
    build = output / "build"
    optional = [name for name in OPTIONAL_ACTORS if name in selected]
    report = {"schema": 1, "kind": PUBLISHED_BUILD if published else GIT_BUILD, "status": "failed",
              "builder_sha256": sha256(__file__),
              "build_targets_sha256": sha256(build_targets.__file__),
              "build_layout_sha256": sha256(layout.__file__),
              "source": str(source) if source is not None else None,
              "prefix": str(prefix), "build": str(build), "build_type": build_type, "commands": [],
              "host": {"system": platform.system(), "machine": platform.machine()}, "scope": build_scope(optional)}
    receipt = output / "build-result.json"
    tree_ready = False
    qualification = None
    try:
        policy_sha256 = sha256(POLICY)
        if published:
            import published_source

            source, inputs = published_source.stage(published_inputs.resolve(), output)
            report.update(source=str(source), published_inputs=inputs,
                          published_verifier_sha256=sha256(published_source.__file__))
        elif reference_target() != (TAG, REVISION):
            raise ValueError("reference policy changed before building")
        report["reference_policy_sha256"] = policy_sha256
        report["upstream"] = recorded_source_state(report)
        quiche = None
        if quiche_provider is not None:
            from reference.quiche_provider import load_provider

            quiche = load_provider(quiche_provider)
        env, report["build_environment"] = meson_environment(deps_prefix, ninja, quiche=quiche)
        report["tool_versions"] = []
        for name, command in (("meson-version", [str(meson), "--version"]),
                              ("compiler-version", [*shlex.split(env.get("CC", "cc")), "--version"])):
            row = run_logged(output, name, command, env, timeout=30)
            report["tool_versions"].append(row)
            if row["exit_code"]:
                raise ValueError("cannot record actual build tool version: " + name)
        setup = meson_setup(meson, build, source, prefix, published=published,
                            build_type=build_type, experimental=experimental)
        configured = run_logged(output, "meson-setup", setup, env)
        report["commands"].append(configured)
        require_command(configured)
        compiled = compile_profiles(output, meson, build, jobs, optional, env)
        tree_ready = True
        report["commands"].append(compiled)
        if recover_qualification and compiled["exit_code"]:
            # The successful subset uses the configured prefix and canonical build log.
            compiled["log"] = str(Path(compiled["log"]).rename(output / "meson-full-build.log"))
            qualification = {**report, "scope": build_scope(QUALIFICATION_PROFILES), "commands": [configured]}
        require_command(compiled)
        stage_build(report, build, prefix, optional)
        if quiche is not None:
            staged = quiche.stage(prefix)
            # Verify the chosen shared library under the same loader settings as the benchmark.
            communicator = Path(report[QUIC_PROFILE]["artifacts"]["communicator"]["path"])
            library = prefix / "lib" / quiche.library.name
            report["quiche_provider"] = {"receipt": str(quiche_provider), "inputs": quiche.inputs, "library": staged}
            report["commands"].append(verify_quiche_link(output, communicator, library, prefix))
            if load_provider(quiche_provider).inputs != quiche.inputs:
                raise ValueError("libquiche provider changed during reference build")
        mark_built(report, prefix)
    except Exception as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        save(receipt, report)
    result = {"status": report["status"], "receipt": str(receipt), "failure": report.get("failure")}
    if qualification is not None:
        result["qualification_status"] = "failed"
        try:
            verify_build_inputs(qualification)
            compiled = compile_profiles(output, meson, build, jobs, QUALIFICATION_PROFILES, env)
            qualification["commands"].append(compiled)
            require_command(compiled)
            stage_build(qualification, build, prefix, QUALIFICATION_PROFILES)
            mark_built(qualification, prefix)
            qualified_receipt = output / "qualification-result.json"
            save(qualified_receipt, qualification)
            result.update(qualification_status="passed", qualification_receipt=str(qualified_receipt))
        except Exception as error:
            result["qualification_failure"] = str(error)
            # An interrupted build can leave incomplete outputs in the tree.
            tree_ready = not isinstance(error, subprocess.TimeoutExpired)
    if prepare_hello and tree_ready:
        try:
            result["hello_build"] = str(prepare_hello_build(output, report, meson, build, jobs, env, optional))
        except Exception as error:
            result["hello_failure"] = str(error)
    print(json.dumps(result))
    return 0 if report["status"] == "passed" and (not prepare_hello or "hello_build" in result) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print-target", choices=("release", "revision", "archive", "signature", "signing-key"))
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--source", type=Path, help="unmodified checkout of the pinned C comparison tag")
    sources.add_argument("--published-inputs", type=Path, help="directory with the GNU archive, detached signature and release-key.asc")
    parser.add_argument("--with-all", action="store_true", help="also build every optional nonexperimental profile")
    for name in OPTIONAL_ACTORS:
        profile = name.replace("_", "-")
        parser.add_argument(f"--with-{profile}", dest="profiles", action="append_const", const=name, default=[],
                            help=f"also build the official {profile} profile")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--prefix", type=Path)
    parser.add_argument("--prepare-hello", action="store_true", help="also prepare the pinned Meson tree for the HELLO oracle")
    parser.add_argument("--recover-qualification", action="store_true",
                        help="try STATISTICS and Resolver in the same Meson tree after a full compile failure")
    parser.add_argument("--deps-prefix", type=Path)
    parser.add_argument("--quiche-provider", type=Path, help="verified private libquiche receipt for --with-peer-quic")
    parser.add_argument("--meson", default=shutil.which("meson") or "meson", type=Path)
    parser.add_argument("--ninja", type=Path)
    parser.add_argument("--jobs", default=4, type=int)
    parser.add_argument("--build-type", choices=BUILD_TYPES, default=DEFAULT_BUILD_TYPE,
                        help="Meson build type (use release for benchmarks)")
    args = parser.parse_args()
    if args.print_target and (args.with_all or args.profiles or args.quiche_provider or args.prepare_hello or args.recover_qualification):
        parser.error("--print-target does not build programs")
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
    profiles = set(args.profiles)
    if args.with_all:
        profiles.update(name for name in OPTIONAL_ACTORS if name != QUIC_PROFILE)
    if (QUIC_PROFILE in profiles) != (args.quiche_provider is not None):
        parser.error("--with-peer-quic and --quiche-provider must be used together")
    if args.prepare_hello and args.published_inputs is not None:
        parser.error("--prepare-hello requires --source")
    return build_reference(output=args.output, prefix=args.prefix, meson=args.meson, ninja=args.ninja,
                           jobs=args.jobs, deps_prefix=args.deps_prefix, source=args.source,
                           published_inputs=args.published_inputs, profiles=profiles,
                           build_type=args.build_type, quiche_provider=args.quiche_provider, prepare_hello=args.prepare_hello,
                           recover_qualification=args.recover_qualification)


if __name__ == "__main__":
    raise SystemExit(main())
