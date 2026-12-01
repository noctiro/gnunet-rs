"""Build an independent Stage application from the distributed source HAR."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

PLATFORM = Path(__file__).resolve().parent
ROOT = PLATFORM.parents[1]
FIXTURE = ROOT / "tools/ci/openharmony-sdk-consumer"
LIBRARY = "libgnunet_node.so"
BYTECODE = "ets/modules.abc"


def library_digests(package):
    profile = (PLATFORM / "abis.tsv").read_text(encoding="utf-8")
    abis = {line.split("\t", 1)[0] for line in profile.splitlines()}
    expected = {f"libs/{abi}/{LIBRARY}" for abi in abis}
    found = {
        file.relative_to(package).as_posix(): file
        for file in (package / "libs").rglob("*.so")
        if file.is_file()
    }
    if found.keys() != expected:
        missing = sorted(expected - found.keys())
        unexpected = sorted(found.keys() - expected)
        raise ValueError(f"Invalid source HAR native libraries: missing {missing}; unexpected {unexpected}")
    digests = {}
    for name, file in found.items():
        with file.open("rb") as data:
            digests[name] = hashlib.file_digest(data, "sha256").digest()
    return digests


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
                if hashlib.file_digest(actual, "sha256").digest() != expected:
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
                return
    raise ValueError(f"Consumer HAP is missing Ark bytecode records: {sorted(missing)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_har", type=Path, help="extracted directory from the OpenHarmony SDK artifact")
    parser.add_argument("--sdk-home", type=Path, required=True, help="OpenHarmony SDK home containing its API directory")
    args = parser.parse_args()

    sdk_home = args.sdk_home.resolve()
    api = json.loads((PLATFORM / "sdk-release.json").read_text(encoding="utf-8"))["api"]
    executables = ("ohpm", "hvigorw", sdk_home / str(api) / "toolchains/ark_disasm")
    paths = [shutil.which(tool) for tool in executables]
    for tool, path in zip(executables, paths, strict=True):
        if path is None:
            parser.error(f"missing OpenHarmony application build tool: {tool}")
    ohpm, hvigor, disassembler = (Path(path).resolve() for path in paths)
    package = args.source_har.resolve()
    if not (package / "oh-package.json5").is_file():
        parser.error(f"source HAR is missing oh-package.json5: {package}")

    work = ROOT / "target/openharmony"
    if work.is_relative_to(package):
        parser.error("source HAR must not contain the consumer output directory")
    work.mkdir(parents=True, exist_ok=True)
    project = Path(tempfile.mkdtemp(prefix="consumer.", dir=work))
    print(f"OpenHarmony consumer project: {project}", file=sys.stderr)
    try:
        shutil.copytree(FIXTURE, project, dirs_exist_ok=True)
        staged = project / "gnunet_node"
        shutil.copytree(package, staged)
        source_libraries = library_digests(staged)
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
        verify_hap(outputs[0], source_libraries, disassembler, project)
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        raise SystemExit(f"OpenHarmony SDK consumer failed: {error}") from error
    print(outputs[0])


if __name__ == "__main__":
    main()
