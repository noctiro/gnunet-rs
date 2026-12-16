"""Compile local public-API probes against a verified upstream C build."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from build_reference import run_logged, save, sha256
from reference.layout import PUBLIC_CONFIG_HEADER
from daemon_compare.inputs import ReferenceBuild, verify_digests


@dataclass(frozen=True)
class ApiProbe:
    profile: str
    program: str
    source: Path
    builder: Path
    libraries: tuple[tuple[str, str], ...]
    cflags: tuple[str, ...] = ()
    self_test: tuple[str, ...] = ()
    record_generated_header: bool = False

    @property
    def kind(self):
        return f"local-{self.program.replace('_', '-')}-build"

    def _link_inputs(self, reference):
        if reference.profile != self.profile:
            raise ValueError(f"{self.program} requires a verified {self.profile} reference build")
        generated = Path(reference.receipt["build"]).resolve() / PUBLIC_CONFIG_HEADER
        libdir = Path(reference.receipt["prefix"]).resolve() / "lib"
        suffix = ".dylib" if sys.platform == "darwin" else ".so"
        libraries = [libdir / (stem + suffix) for _, stem in self.libraries]
        return generated, libdir, libraries

    def _input_digests(self, reference, generated, libraries):
        digests = {path: sha256(path) for path in (self.source, self.builder, Path(__file__).resolve())}
        # The base statistics build does not record the public header. For
        # probes explicitly opting in, bind it into the local probe receipt
        # instead, and verify it both before and after the compile and run.
        if self.record_generated_header and generated not in reference.digests:
            digests[generated] = sha256(generated)
        for path in libraries if generated in digests else (generated, *libraries):
            if path not in reference.digests:
                raise ValueError(f"probe input is missing from the official build: {path}")
            digests[path] = reference.digests[path]
        return digests

    def load_build(self, reference: ReferenceBuild, receipt: Path) -> tuple[Path, dict[Path, str]]:
        """Select a prepared driver and the file digests not owned by the reference."""
        raw = receipt.read_bytes()
        result = json.loads(raw)
        generated, _, libraries = self._link_inputs(reference)
        inputs = self._input_digests(reference, generated, libraries)
        program = receipt.with_name(self.program)
        if (not isinstance(result, dict) or result.get("schema") != 1 or result.get("kind") != self.kind
                or result.get("status") != "passed" or result.get("reference_receipt") != reference.receipt_identity()
                or result.get("inputs") != {str(path): digest for path, digest in inputs.items()}):
            raise ValueError(f"{self.program} build receipt does not match the selected reference inputs: {receipt}")
        executable = result.get("executable")
        if (not isinstance(executable, dict) or executable.get("path") != str(program)
                or not isinstance(executable.get("sha256"), str)):
            raise ValueError(f"{self.program} build receipt does not name its executable: {receipt}")
        if self.self_test:
            commands = result.get("commands")
            check = commands[-1] if isinstance(commands, list) and commands else None
            if (not isinstance(check, dict) or check.get("name") != "self-test"
                    or check.get("argv") != [str(program), *self.self_test]
                    or type(check.get("exit_code")) is not int or check["exit_code"] != 0):
                raise ValueError(f"{self.program} requires a successful self-test; rebuild {receipt}")
        digests = {path: digest for path, digest in inputs.items() if path not in reference.digests}
        return program, {**digests, program: executable["sha256"], receipt: hashlib.sha256(raw).hexdigest()}

    def build(self, reference: ReferenceBuild, output: Path) -> Path:
        """Return the absolute executable path and write its build receipt."""
        generated, libdir, libraries = self._link_inputs(reference)
        output = output.resolve()
        source, upstream_build, prefix = (
            Path(reference.receipt[key]).resolve() for key in ("source", "build", "prefix")
        )
        if any(output.is_relative_to(path) or path.is_relative_to(output)
               for path in (source, upstream_build, prefix)):
            raise ValueError("probe output must be disjoint from the official source, build and prefix")
        output.mkdir(parents=True, mode=0o700)

        receipt = output / "build-result.json"
        program = output / self.program
        report = {"schema": 1, "kind": self.kind, "status": "failed",
                  "reference_receipt": reference.receipt_identity(), "commands": []}
        try:
            settings = reference.receipt["build_environment"]
            command = shlex.split(settings.get("CC", "cc"))
            executable = shutil.which(command[0]) if command else None
            if executable is None:
                raise ValueError("reference C compiler is not available")
            compiler_path = Path(executable).absolute()
            command[0] = str(compiler_path)
            compiler_file = compiler_path.resolve(strict=True)
            compiler_digest = sha256(compiler_file)
            report["compiler"] = {"path": str(compiler_path), "file": str(compiler_file), "sha256": compiler_digest}

            probe_inputs = self._input_digests(reference, generated, libraries)
            report["inputs"] = {str(path): digest for path, digest in probe_inputs.items()}
            verify_digests(probe_inputs)

            linker = ["-Xlinker", "-rpath", "-Xlinker", str(libdir)]
            if sys.platform == "linux":
                linker.extend(("-Xlinker", "-rpath-link", "-Xlinker", str(libdir)))
            argv = [*command, *shlex.split(settings.get("CFLAGS", "")),
                    "-std=gnu11", "-D_DARWIN_C_SOURCE", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
                    "-I" + str(generated.parent), "-I" + str(source / "src/include"),
                    *shlex.split(settings.get("CPPFLAGS", "")), *self.cflags, str(self.source),
                    *shlex.split(settings.get("LDFLAGS", "")), *linker,
                    *map(str, libraries), "-o", str(program)]

            def run(name, args, env, timeout):
                row = run_logged(output, name, args, env, timeout=timeout)
                report["commands"].append(row)
                if row["exit_code"] != 0:
                    raise ValueError(f"{self.program} {name} failed; see {row['log']}")
                return row

            env = dict(os.environ)
            version = run("compiler-version", [*command, "--version"], env, 30)
            report["compiler"]["version"] = Path(version["log"]).read_text(errors="replace").strip()
            run("compile", argv, env, 120)
            if not program.is_file() or not os.access(program, os.X_OK):
                raise ValueError(f"the compiler did not produce an executable {self.program}")
            digest = sha256(program)
            if self.self_test:
                run("self-test", [str(program), *self.self_test], reference.environment, 10)
                verify_digests({program: digest})
            if not (reference.receipt_unchanged() and reference.source_unchanged() and reference.artifacts_unchanged()):
                raise ValueError(f"official reference inputs changed while building {self.program}")
            verify_digests({**probe_inputs, compiler_path: compiler_digest})
            report.update(status="passed", executable={"path": str(program), "sha256": digest})
            return program
        except Exception as error:
            report["failure"] = f"{type(error).__name__}: {error}"
            raise
        finally:
            save(receipt, report)

    def cli(self, description: str) -> int:
        parser = argparse.ArgumentParser(description=description)
        parser.add_argument("--reference", type=Path, required=True, help="official C build receipt")
        parser.add_argument("--output", type=Path, required=True, help="new directory for the probe and its receipt")
        args = parser.parse_args()
        try:
            print(self.build(ReferenceBuild.load(args.reference, self.profile), args.output))
        except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
            parser.exit(1, f"{parser.prog}: {error}\n")
        return 0
