"""Resolve compiler inputs from a single Cargo build's JSON messages."""

import json
import os
from pathlib import Path


ARTIFACTS_SOURCE = Path(__file__).resolve()
MAX_CARGO_LOG = 16 * 1024 * 1024


class CargoArtifacts:
    def __init__(self, stdout):
        self._rows = []
        self._last_reason = None
        self._finishes = []
        for line in stdout.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("invalid Cargo message")
            self._last_reason = row.get("reason")
            if self._last_reason == "compiler-artifact":
                self._rows.append(row)
            elif self._last_reason == "build-finished":
                self._finishes.append(row.get("success"))

    def isolated_executable(self, kind, name, manifest, *, optimized=False):
        """Resolve one live program from exactly one successful single-target build."""
        executable = self.reported_isolated_executable(kind, name, manifest, optimized=optimized)
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise ValueError(f"{name} is not an executable file: {executable}")
        return executable

    def reported_isolated_executable(self, kind, name, manifest, *, optimized=False):
        """Identify a single successful build's original path after its files are moved."""
        if (self._last_reason != "build-finished" or len(self._finishes) != 1
                or self._finishes[0] is not True):
            raise ValueError(f"{name} requires a single successful terminal Cargo build status")
        try:
            artifact = self._select(name, manifest, kind, test=False)
            if optimized and artifact.get("profile", {}).get("opt_level") not in {"1", "2", "3", "s", "z"}:
                raise ValueError(f"{name} was not built with optimization")
            executable = self._reported_path(artifact, kind, name)
            count = sum(row["target"]["kind"] in (["bin"], ["example"]) for row in self._rows)
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"malformed Cargo artifact for {name}") from error
        if count != 1:
            raise ValueError(f"Cargo build for {name} contains additional executable targets")
        if not executable.is_absolute():
            raise ValueError(f"{name} did not report an absolute executable path: {executable}")
        return executable

    def rlib(self, name, manifest, *, package_id=None):
        """Select the rlib for a manifest; an expected package ID forbids conflicts."""
        row = self._select(name, manifest, "lib", package_id)
        paths = [Path(filename) for filename in row.get("filenames", ())
                 if filename.endswith(".rlib")]
        if len(paths) != 1:
            raise ValueError(f"library artifact has missing/ambiguous rlib for {name}: {paths}")
        return paths[0]

    def example(self, name, manifest):
        """Select the named example executable without assuming its filename."""
        return self._executable(name, manifest, "example")

    def exact_examples(self, names, manifest, *, package_id):
        """Bind a dedicated example build to its entire requested set and package."""
        expected = set(names)
        actual = {row["target"]["name"] for row in self._rows if row["target"]["kind"] == ["example"]}
        if actual != expected:
            raise ValueError(f"Cargo example set mismatch: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}")
        return {name: self._executable(name, manifest, "example", package_id=package_id)
                for name in sorted(expected)}

    def binary(self, name, manifest):
        """Select the named package binary without assuming its filename."""
        return self._executable(name, manifest, "bin")

    def _executable(self, name, manifest, kind, *, package_id=None):
        row = self._select(name, manifest, kind, package_id, test=False)
        return self._reported_path(row, kind, name)

    @staticmethod
    def _reported_path(row, kind, name):
        if not row.get("executable"):
            raise ValueError(f"Cargo {kind} {name} did not report an executable")
        return Path(row["executable"])

    def _select(self, name, manifest, kind, package_id=None, *, test=None):
        manifest = Path(manifest).resolve()
        selected = []
        label = "library" if kind == "lib" else kind
        for row in self._rows:
            target = row["target"]
            if target["name"] != name or target["kind"] != [kind]:
                continue
            if test is not None and row.get("profile", {}).get("test") is not test:
                continue
            reported = row.get("manifest_path")
            if not reported or Path(reported).resolve() != manifest:
                if package_id is not None:
                    raise ValueError(f"foreign actual {label} manifest for {name}: {reported}")
                continue
            if package_id is not None and row.get("package_id") != package_id:
                raise ValueError(f"foreign actual {label} package id for {name}: {row.get('package_id')}")
            selected.append(row)
        if len(selected) != 1:
            raise ValueError(f"expected one Cargo {kind} artifact for {name} in {manifest}, got {len(selected)}")
        return selected[0]

    def rustc_dependency_args(self):
        """Include Cargo's actual per-unit dependency folders without layout guesses."""
        directories = {Path(filename).parent for row in self._rows
                       for filename in row["filenames"] if self._is_rust_library(row, filename)}
        if not directories:
            raise ValueError("Cargo build reported no Rust library artifacts")
        return [arg for directory in sorted(directories)
                for arg in ("-L", f"dependency={directory}")]

    @staticmethod
    def _is_rust_library(row, filename):
        if filename.endswith((".rlib", ".rmeta")):
            return True
        return (any(kind in ("proc-macro", "dylib") for kind in row["target"]["kind"])
                and filename.endswith((".dll", ".dylib", ".so")))
