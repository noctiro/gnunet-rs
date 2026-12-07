"""Build an independent Stage application from the distributed source HAR."""

import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from hap import verify_manifest
from provenance import (
    BYTECODE, CONSUMER_RECEIPT, FIXTURE, MAX_ARTIFACT_BYTES, MAX_ENTRIES, ROOT, abi_profile,
    checkout_revision, file_identity, new_consumer_receipt, sdk_profile, write_receipt,
)

CANDIDATE_DIR = "verified"
PROJECT_FILES = ("AppScope", "entry", "hvigor", "hvigorfile.ts", "oh-package.json5")
SOURCE_FILES = (
    "Index.ets", "LICENSE", "NOTICE.md", "THIRD_PARTY_LICENSES.txt", "oh-package.json5",
    "build-profile.json5", "hvigorfile.ts", "src/main/module.json5",
    "src/main/ets/NodeOptions.ets", "src/main/ets/workers/GnNodeWorker.ets",
    "src/main/cpp/types/libgnunet_node/index.d.ts",
    "src/main/cpp/types/libgnunet_node/oh-package.json5",
)


def verify_source_har(package):
    """Validate the package tree without reading file contents."""
    pending = [package]
    files = {}
    entries = size = 0
    while pending:
        for path in pending.pop().iterdir():
            entries += 1
            if entries > MAX_ENTRIES:
                raise ValueError("Source HAR has too many entries")
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                size += info.st_size
                if size > MAX_ARTIFACT_BYTES:
                    raise ValueError("Source HAR contents exceed the artifact size limit")
                files[path.relative_to(package).as_posix()] = info.st_size
            else:
                raise ValueError(f"Expected a regular file or directory in the source HAR: {path}")

    for name in SOURCE_FILES:
        if not files.get(name):
            raise ValueError(f"Missing or empty source HAR file: {name}")
    expected = set(abi_profile())
    libraries = {name for name in files if name.startswith("libs/") and name.endswith(".so")}
    if libraries != expected:
        missing = sorted(expected - libraries)
        unexpected = sorted(libraries - expected)
        raise ValueError(f"Invalid source HAR native libraries: missing {missing}; unexpected {unexpected}")
    for name in sorted(libraries):
        if not files[name]:
            raise ValueError(f"Empty source HAR native library: {name}")
    return sorted(libraries)


def stage_source_har(package, destination):
    libraries = verify_source_har(package)
    shutil.copytree(package, destination, symlinks=True)
    digests = {}
    for name in libraries:
        with (destination / name).open("rb") as stream:
            digests[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return digests


def stage_project(project, api):
    template = FIXTURE / "build-profile.json5.in"
    for name in PROJECT_FILES:
        source = FIXTURE / name
        if source.is_dir():
            shutil.copytree(source, project / name, dirs_exist_ok=True)
        else:
            shutil.copyfile(source, project / name)
    (project / "build-profile.json5").write_text(
        template.read_text(encoding="utf-8").replace("@SDK_API@", str(api)), encoding="utf-8",
    )


def verify_hap(hap, source_libraries, disassembler, project):
    bytecode = project / "modules.abc"
    assembly = project / "modules.pa"
    with zipfile.ZipFile(hap) as package:
        verify_manifest(package)
        names = package.namelist()
        packaged = [name for name in names if name.startswith("libs/") and name.endswith(".so")]
        if sorted(packaged) != sorted(source_libraries):
            raise ValueError(f"Unexpected consumer HAP native libraries: {sorted(packaged)}")
        for name, expected in source_libraries.items():
            with package.open(name) as actual:
                if hashlib.file_digest(actual, "sha256").hexdigest() != expected:
                    raise ValueError(f"Consumer HAP changed the distributed native library: {name}")
        if names.count(BYTECODE) != 1:
            raise ValueError(f"Expected one consumer HAP bytecode file: {BYTECODE}")
        with package.open(BYTECODE) as data, bytecode.open("wb") as output:
            shutil.copyfileobj(data, output)

    subprocess.run([disassembler, bytecode, assembly], check=True, stdout=sys.stderr)
    missing = {
        ("entry", ".ets.entryability.EntryAbility"),
        ("gnunet_node", ".ets.GnNode"),
        ("gnunet_node", ".ets.workers.GnNodeWorker"),
    }
    with assembly.open(encoding="utf-8") as records:
        for line in records:
            fields = line.split(maxsplit=2)
            if len(fields) < 2 or fields[0] != ".record" or "<external>" in line:
                continue
            # Records use bundle&package/path&version. ark_disasm prints '/' as '.'.
            record = fields[1].strip('"').split("&")
            if len(record) != 3:
                continue
            name, _, module = record[1].replace("/", ".").partition(".")
            missing = {(pkg, suffix) for pkg, suffix in missing if pkg != name or not ("." + module).endswith(suffix)}
            if not missing:
                return bytecode
    raise ValueError(f"Consumer HAP is missing Ark bytecode records: {sorted(missing)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_har", type=Path, help="generated or extracted OpenHarmony source HAR directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sdk-home", type=Path, help="OpenHarmony SDK home containing its API directory")
    mode.add_argument("--check-source", action="store_true", help="check the source HAR before distribution")
    parser.add_argument("--qualify", action="store_true", help="write a consumer receipt from a clean checkout")
    args = parser.parse_args()
    package = args.source_har.resolve()
    if args.check_source:
        if args.qualify:
            parser.error("--qualify requires --sdk-home")
        try:
            verify_source_har(package)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return

    sdk_home = args.sdk_home.resolve()
    sdk = sdk_profile()
    api = sdk["api"]
    executables = ("ohpm", "hvigorw", sdk_home / str(api) / "toolchains/ark_disasm")
    paths = [shutil.which(tool) for tool in executables]
    for tool, path in zip(executables, paths, strict=True):
        if path is None:
            parser.error(f"missing OpenHarmony application build tool: {tool}")
    ohpm, hvigor, disassembler = (Path(path).resolve() for path in paths)
    work = ROOT / "target/openharmony"
    if work.is_relative_to(package):
        parser.error("source HAR must not contain the consumer output directory")
    work.mkdir(parents=True, exist_ok=True)
    project = Path(tempfile.mkdtemp(prefix="consumer.", dir=work))
    print(f"OpenHarmony consumer project: {project}", file=sys.stderr)
    try:
        revision = checkout_revision() if args.qualify else None
        stage_project(project, api)
        source_libraries = stage_source_har(package, project / "gnunet_node")
        sdk_path = str(sdk_home).replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
        (project / "local.properties").write_text(f"sdk.dir={sdk_path}\n", encoding="utf-8")
        env = {**os.environ, "OHOS_BASE_SDK_HOME": str(sdk_home), "OHOS_SDK_HOME": str(sdk_home)}
        subprocess.run([ohpm, "install", "--all"], cwd=project, env=env, check=True, stdout=sys.stderr)
        subprocess.run([
            hvigor, "assembleHap", "--mode", "module", "-p", "module=entry@default",
            "-p", "product=default", "-p", "buildMode=release", "--no-daemon",
        ], cwd=project, env=env, check=True, stdout=sys.stderr)
        outputs = list((project / "entry/build/default/outputs/default").glob("*-unsigned.hap"))
        if len(outputs) != 1:
            raise ValueError("Expected one unsigned OpenHarmony consumer HAP")
        output = outputs[0]
        bytecode = verify_hap(output, source_libraries, disassembler, project)
        if revision is not None:
            if revision != checkout_revision():
                raise ValueError("Source checkout changed during the consumer build")
            candidate = project / CANDIDATE_DIR
            candidate.mkdir()
            output = output.replace(candidate / output.name)
            with bytecode.open("rb") as stream:
                bytecode_sha256 = file_identity(stream)["sha256"]
            receipt = new_consumer_receipt(revision, sdk, source_libraries, bytecode_sha256, output)
            write_receipt(candidate / CONSUMER_RECEIPT, receipt)
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        raise SystemExit(f"OpenHarmony SDK consumer failed: {error}") from error
    print(output)


if __name__ == "__main__":
    main()
