"""Compile local public-API probes against a verified upstream C build."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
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

    def build(self, reference: ReferenceBuild, output: Path) -> Path:
        """Return the absolute executable path and write its build receipt."""
        if reference.profile != self.profile:
            raise ValueError(f"{self.program} requires a verified {self.profile} reference build")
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
        kind = f"local-{self.program.replace('_', '-')}-build"
        report = {"schema": 1, "kind": kind, "status": "failed",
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

            generated = upstream_build / PUBLIC_CONFIG_HEADER
            libdir = prefix / "lib"
            suffix = ".dylib" if sys.platform == "darwin" else ".so"
            libraries = [libdir / (stem + suffix) for _, stem in self.libraries]
            probe_inputs = {path: sha256(path) for path in (self.source, self.builder, Path(__file__).resolve())}
            for path in (generated, *libraries):
                if path not in reference.digests:
                    raise ValueError(f"probe input is missing from the official build: {path}")
                probe_inputs[path] = reference.digests[path]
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
            env = dict(os.environ)
            for name, args, timeout in (("compiler-version", [*command, "--version"], 30),
                                        ("compile", argv, 120)):
                row = run_logged(output, name, args, env, timeout=timeout)
                report["commands"].append(row)
                if row["exit_code"] != 0:
                    raise ValueError(f"{self.program} {name} failed; see {row['log']}")
                if name == "compiler-version":
                    report["compiler"]["version"] = Path(row["log"]).read_text(errors="replace").strip()

            if not program.is_file() or not os.access(program, os.X_OK):
                raise ValueError(f"the compiler did not produce an executable {self.program}")
            if not (reference.receipt_unchanged() and reference.source_unchanged() and reference.artifacts_unchanged()):
                raise ValueError(f"official reference inputs changed while building {self.program}")
            verify_digests({**probe_inputs, compiler_path: compiler_digest})
            report.update(status="passed", executable={"path": str(program), "sha256": sha256(program)})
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
