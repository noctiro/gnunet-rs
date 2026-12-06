"""Share the workspace lint tables with generated standalone Cargo manifests."""

from pathlib import Path
import re


LINTS_SOURCE = Path(__file__).resolve()
_TABLE = re.compile(r"(?m)^[ \t]*(?:\[\[[^\]\n]+\]\]|\[([^\]\n]+)\])[ \t]*(?:#.*)?$")
_PREFIX = "workspace.lints."
_KINDS = ("rust", "clippy", "rustdoc")


def workspace_lints(manifest):
    """Extract the explicit lint tables from this repository's Cargo manifest."""
    tables = list(_TABLE.finditer(manifest))
    result = {}
    for table, next_table in zip(tables, tables[1:] + [None]):
        name = (table[1] or "").strip()
        if not name.startswith(_PREFIX):
            continue
        kind = name.removeprefix(_PREFIX)
        if kind not in _KINDS or kind in result:
            raise ValueError(f"unexpected workspace lint table: {name}")
        body = manifest[table.end():next_table.start() if next_table else len(manifest)]
        result[kind] = "\n".join(
            line.strip() for line in body.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    if result.keys() != set(_KINDS) or not all(result.values()):
        raise ValueError("expected nonempty workspace lint tables for Rust, Clippy and rustdoc")
    return result


def standalone_lints(manifest):
    """Render the same levels and priorities without workspace inheritance."""
    tables = workspace_lints(manifest)
    return "\n".join(f"[lints.{kind}]\n{tables[kind]}\n" for kind in _KINDS)
