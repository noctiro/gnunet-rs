"""Find local source inputs for native and embedded Cargo reference checks."""

import json
import os
from pathlib import Path
import subprocess


SOURCES_HELPER = Path(__file__).resolve()


def package_roots(repository, cargo, *packages):
    """Collect declared local dependencies across target, dev and optional configurations."""
    repository = Path(repository).resolve()
    metadata = json.loads(subprocess.check_output([
        *cargo, "metadata", "--offline", "--locked", "--no-deps", "--format-version=1",
        "--manifest-path", str(repository / "Cargo.toml"),
    ], cwd=repository))
    by_path = {Path(row["manifest_path"]).parent.resolve(): row for row in metadata["packages"]}
    by_name = {row["name"]: path for path, row in by_path.items()}
    pending = [by_name[name] for name in packages]
    visited = set()
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        if path not in by_path or not path.is_relative_to(repository):
            raise ValueError(f"local dependency outside the fingerprinted workspace: {path}")
        visited.add(path)
        pending.extend(Path(dep["path"]).resolve() for dep in by_path[path]["dependencies"]
                       if dep.get("path") is not None)
    return sorted(visited)


def package_sources(repository, cargo, *packages):
    """Enumerate again for each snapshot so added source files are observable."""
    def fail(error):
        raise error

    paths = {SOURCES_HELPER}
    for root in package_roots(repository, cargo, *packages):
        for base, directories, names in os.walk(root, onerror=fail):
            directories[:] = [name for name in directories if name not in {".git", "target", "__pycache__"}]
            paths.update(Path(base) / name for name in names)
    return sorted(paths)
