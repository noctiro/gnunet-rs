"""Build an independent Stage application from the distributed source HAR."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from provenance import (
    BYTECODE, CONSUMER_RECEIPT, FIXTURE, ROOT, abi_profile, checkout_revision,
    file_identity, new_consumer_receipt, sdk_profile, sha256, source_har_inventory, write_receipt,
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
    for name in SOURCE_FILES:
        asset = package / name
        if not asset.is_file() or asset.stat().st_size == 0:
            raise ValueError(f"Missing or empty source HAR file: {name}")
    expected = set(abi_profile())
    found = {
        file.relative_to(package).as_posix(): file
        for file in (package / "libs").rglob("*.so")
        if file.is_file()
    }
    if found.keys() != expected:
        missing = sorted(expected - found.keys())
        unexpected = sorted(found.keys() - expected)
        raise ValueError(f"Invalid source HAR native libraries: missing {missing}; unexpected {unexpected}")
    for file in found.values():
        if file.stat().st_size == 0:
            raise ValueError(f"Empty source HAR native library: {file}")
    return found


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
                with bytecode.open("rb") as stream:
                    return file_identity(stream)["sha256"]
    raise ValueError(f"Consumer HAP is missing Ark bytecode records: {sorted(missing)}")


def source_inputs(package):
    libraries = verify_source_har(package)
    inventory, digest = source_har_inventory(package)
    return {name: inventory[name]["sha256"] for name in libraries}, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_har", type=Path, help="extracted directory from the OpenHarmony SDK artifact")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sdk-home", type=Path, help="OpenHarmony SDK home containing its API directory")
    mode.add_argument("--check-source", action="store_true", help="check the source HAR before distribution")
    parser.add_argument("--source-sha256", metavar="SHA256",
                        type=sha256, help="expected source HAR tree SHA-256 from the packaging job")
    args = parser.parse_args()
    package = args.source_har.resolve()
    if args.check_source:
        if args.source_sha256 is not None:
            parser.error("--source-sha256 requires --sdk-home")
        try:
            _, digest = source_inputs(package)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(digest)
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
        revision = checkout_revision() if args.source_sha256 is not None else None
        stage_project(project, api)
        staged = project / "gnunet_node"
        shutil.copytree(package, staged, symlinks=True)
        source_libraries, digest = source_inputs(staged)
        if args.source_sha256 is not None and digest != args.source_sha256:
            raise ValueError("Staged source HAR differs from the packaging job")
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
            receipt = new_consumer_receipt(revision, sdk, digest, source_libraries, bytecode, output)
            write_receipt(candidate / CONSUMER_RECEIPT, receipt)
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        raise SystemExit(f"OpenHarmony SDK consumer failed: {error}") from error
    print(output)


if __name__ == "__main__":
    main()
