"""Validate a normal ARM build receipt and compile callers with its C flags."""

import hashlib
import json
from pathlib import Path
import shlex
import subprocess

import build_reference
from reference import policy

from build_reference import REVISION as PINNED_REVISION, TAG as PINNED_TAG, sha256 as sha


MODULE = Path(__file__).resolve()
ROOT = MODULE.parents[2]
ARM_BUILD = "unmodified-official-c-arm-reference-build"
COMPILE_DATABASE = "compile_commands.json"


def validate_data(receipt, source, current):
    source = Path(source).resolve()
    upstream = receipt.get("upstream", {})
    if (receipt.get("kind") != ARM_BUILD or receipt.get("status") != "passed"
            or receipt.get("source_unchanged") is not True
            or upstream.get("revision") != PINNED_REVISION or upstream.get("tag") != PINNED_TAG
            or not upstream.get("tracked_files") or upstream.get("tracked_sources_clean") is not True
            or upstream != current):
        raise ValueError("normal ARM reference source commitment does not match")

    setups = [row for row in receipt["commands"] if row.get("name") == "meson-setup"]
    if len(setups) != 1 or Path(setups[0]["argv"][3]).resolve() != source:
        raise ValueError("normal build uses another source tree")

    build, prefix = (Path(receipt[key]).resolve() for key in ("build", "prefix"))
    libraries = receipt.get("libraries", [])
    names = {Path(row["path"]).resolve().name for row in libraries}
    if not libraries:
        raise ValueError("normal libraries not declared")
    if not all(any(name.startswith(stem) for name in names) for stem in ("libgnunetarm.", "libgnunetutil.")):
        raise ValueError("both actual normal ARM/util libraries are required")
    if any(Path(row["path"]).absolute().parent != prefix / "lib" for row in libraries):
        raise ValueError("normal library outside declared prefix")

    for key, filename in (("generated_config", build_reference.CONFIG_HEADER), ("compile_commands", COMPILE_DATABASE)):
        if Path(receipt[key]["path"]).resolve() != build / filename:
            raise ValueError(f"wrong normal build input: {key}")
    if receipt.get("runtime_environment") != build_reference.loader_environment(prefix):
        raise ValueError("normal runtime prefix does not match its libraries")

    declared = {}
    for row in (*libraries, receipt["generated_config"], receipt["compile_commands"]):
        path = row["path"]
        if path in declared:
            raise ValueError("duplicate normal build input: " + path)
        if not row.get("sha256") or sha(path) != row["sha256"]:
            raise ValueError("declared normal build input changed: " + path)
        declared[path] = row["sha256"]
    return declared


def load(path, source, repo, *, require_builder_identity=False):
    """Bind the receipt, current helper code, policy and declared build inputs.

    Some probes explicitly require a receipt from the current builder; others
    qualify a retained build by independently checking its source and inputs.
    """
    path, source, repo = (Path(value).resolve() for value in (path, source, repo))
    raw = path.read_bytes()
    receipt = json.loads(raw)
    inputs = {str(path): hashlib.sha256(raw).hexdigest(), str(MODULE): sha(MODULE)}
    helper = Path(build_reference.__file__).resolve()
    for tool in (helper, Path(policy.__file__).resolve(), policy.POLICY):
        digest = sha(tool)
        checkout_tool = repo / tool.relative_to(ROOT)
        if checkout_tool != tool and sha(checkout_tool) != digest:
            raise ValueError(f"normal reference tool differs in the selected repository: {checkout_tool}")
        inputs.update({str(tool): digest, str(checkout_tool): digest})
    if require_builder_identity:
        builder = repo / "tools/reference/build_arm.py"
        builder_digest = sha(builder)
        if inputs[str(helper)] != receipt.get("shared_builder_sha256") or builder_digest != receipt.get("builder_sha256"):
            raise ValueError("normal historical builder/source-state helper differs")
        inputs[str(builder)] = builder_digest

    declared = validate_data(receipt, source, build_reference.source_state(source))
    return receipt, inputs | declared


def load_with_builder_identity(path, source, repo):
    return load(path, source, repo, require_builder_identity=True)


def strict_warning_flags(compiler_version):
    clang = b"clang" in compiler_version.lower()
    return ["-Werror=incompatible-pointer-types", "-Werror=implicit-function-declaration",
            "-Werror=return-stack-address" if clang else "-Werror=return-local-addr", "-Werror=free-nonheap-object",
            "-Werror=incompatible-pointer-types-discards-qualifiers" if clang else "-Werror=discarded-qualifiers"]


def compile_probe(source, output, reference, *, diagnostics=False, strict_fixture=False):
    entries = json.loads(Path(reference["compile_commands"]["path"]).read_bytes())
    row = next(item for item in entries if item["file"].endswith("/arm_api.c"))
    compiler, *options = row.get("arguments") or shlex.split(row["command"])
    flags = []
    pending = iter(options)
    for value in pending:
        if value in {"-o", "-MQ", "-MF", "-MT"}:
            next(pending)
        elif value not in {"-c", "-MD", "-MMD"} and not value.endswith("/arm_api.c"):
            flags.append(value)

    # Strict warnings target owned caller prototypes and lifetimes. Unrelated
    # upstream header warnings stay diagnostic.
    strict = []
    diagnostics = diagnostics or strict_fixture
    if diagnostics:
        version = subprocess.run([compiler, "--version"], capture_output=True)
        if strict_fixture:
            strict = strict_warning_flags(version.stdout)

    lib = Path(reference["prefix"]) / "lib"
    argv = [compiler, *flags, *strict, str(Path(source).resolve()), f"-L{lib}", "-lgnunetarm", "-lgnunetutil",
            f"-Wl,-rpath,{lib}", "-o", str(Path(output).resolve())]
    compiled = subprocess.run(argv, cwd=row["directory"], capture_output=True)
    report = {"argv": argv, "cwd": row["directory"], "exit_code": compiled.returncode}
    if diagnostics:
        # Keep the exact diagnostics for failed compile-only controls as well.
        Path(f"{output}.compile.stdout").write_bytes(compiled.stdout)
        Path(f"{output}.compile.stderr").write_bytes(compiled.stderr)
        Path(f"{output}.compile.json").write_text(json.dumps({
            **report, "strict_fixture": strict_fixture, "compiler_version_stdout_hex": version.stdout.hex(),
            "compiler_version_stderr_hex": version.stderr.hex(),
        }, indent=2) + "\n", encoding="utf-8")
        report.update(compiler_stdout_hex=compiled.stdout.hex(), compiler_stderr_hex=compiled.stderr.hex(),
                      strict_fixture=strict_fixture, strict_flags=strict)
    if compiled.returncode:
        raise RuntimeError(compiled.stderr.decode(errors="replace"))
    return dict(report, source_sha256=sha(source), binary_sha256=sha(output))


def compile_diagnostic_probe(source, output, reference, *, strict_fixture=False):
    return compile_probe(source, output, reference, diagnostics=True, strict_fixture=strict_fixture)
