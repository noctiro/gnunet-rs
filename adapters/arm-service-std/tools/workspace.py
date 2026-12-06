"""Stage the ARM candidate with Cargo's original workspace inheritance."""

import json
from pathlib import Path
import re
import shutil


def stage(repository, candidate, workspace, member):
    """Copy the candidate, workspace manifest and lock; link other source trees."""
    repository = repository.resolve()
    relative = Path(member["manifest_path"]).parent.relative_to(repository)
    root_manifest = (repository / "Cargo.toml").read_text(encoding="utf-8")
    lint_groups = re.findall(r"(?m)^\[workspace\.lints\.(\w+)\][ \t]*(?:#.*)?$", root_manifest)
    if not {"rust", "clippy", "rustdoc"}.issubset(lint_groups):
        raise ValueError("workspace must declare Rust, Clippy and rustdoc lints")
    workspace.mkdir()
    source, destination = repository, workspace
    for component in relative.parts:
        for sibling in source.iterdir():
            if sibling.name == component or sibling.name.startswith(".") or sibling.name == "target":
                continue
            path = destination / sibling.name
            if source == repository and sibling.name in {"Cargo.toml", "Cargo.lock"}:
                shutil.copy2(sibling, path)
            else:
                path.symlink_to(sibling, target_is_directory=sibling.is_dir())
        source, destination = source / component, destination / component
        destination.mkdir()
    shutil.copytree(candidate, destination, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
    return destination


def require_workspace_lints(manifest):
    text = manifest.read_text(encoding="utf-8")
    section = re.search(r"(?ms)^\[lints\][ \t]*(?:#[^\n]*)?\n(.*?)(?=^\[|\Z)", text)
    if not section or not re.search(r"(?m)^\s*workspace\s*=\s*true[ \t]*(?:#.*)?$", section[1]):
        raise ValueError(f"{manifest} must inherit workspace lints")


def package_contract(package, *roots):
    """Compare native Cargo declarations by logical path across checkouts."""
    dependencies = []
    for row in package["dependencies"]:
        dep = {**row, "features": sorted(row["features"])}
        if roots and dep.get("path") is not None:
            path = Path(dep["path"]).resolve()
            for root in roots:
                if path.is_relative_to(root):
                    dep["path"] = path.relative_to(root).as_posix()
                    break
            else:
                raise ValueError(f"dependency outside the checked workspace: {path}")
        dependencies.append(dep)
    return {
        "dependencies": sorted(dependencies, key=lambda row: json.dumps(row, sort_keys=True)),
        "features": {key: sorted(value) for key, value in package["features"].items()},
        **{key: package[key] for key in ("name", "version", "edition", "license", "rust_version")},
    }


def select(metadata, directory):
    return next(package for package in metadata["packages"]
                if Path(package["manifest_path"]).resolve() == directory / "Cargo.toml")


def verify_candidate(actual, candidate, repository, staged, generated):
    require_workspace_lints(generated / "Cargo.toml")
    original = select(actual, candidate)
    isolated = select(staged, generated)
    if staged["workspace_default_members"] != [isolated["id"]]:
        raise ValueError("isolated Cargo invocation must select only the candidate")

    def targets(package):
        base = Path(package["manifest_path"]).parent
        return sorted(json.dumps({**item, "src_path": Path(item["src_path"]).relative_to(base).as_posix()},
                                 sort_keys=True) for item in package["targets"])

    if targets(original) != targets(isolated):
        raise ValueError("staged Cargo targets differ from production")
    if package_contract(original, Path(actual["workspace_root"]), repository) != package_contract(
            isolated, repository, Path(staged["workspace_root"])):
        raise ValueError("staged dependency, feature or package contract differs from production")
