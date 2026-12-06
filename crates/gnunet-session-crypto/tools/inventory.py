#!/usr/bin/env python3
"""List lexical C call sites for the installed GNUnet crypto header."""
import argparse
import hashlib
import json
import re
from pathlib import Path


HEADER = "src/include/gnunet_crypto_lib.h"
CATALOG = "spec/gnunet/api/declarations.json"
COMMENTS_AND_LITERALS = re.compile(
    r"/\*.*?\*/|//[^\n]*|"
    r'"(?:\\.|[^"\\])*"|'
    r"'(?:\\.|[^'\\])*'",
    re.DOTALL,
)
CALL = re.compile(r"\b(GNUNET_CRYPTO_\w+)\s*\(")


def call_sites(source, function_names):
    sites = {name: [] for name in function_names}
    for path in sorted((source / "src").rglob("*.c")):
        if path.name.startswith(("test_", "perf_")) or (
            path.parent == source / "src/lib/util" and path.name.startswith("crypto_")
        ):
            continue
        content = path.read_text(errors="replace")
        if "GNUNET_CRYPTO_" not in content:
            continue
        # Keep the original line numbers and token boundaries across comments.
        code = COMMENTS_AND_LITERALS.sub(lambda m: " " + "\n" * m[0].count("\n"), content)
        relative = path.relative_to(source).as_posix()
        line, previous = 1, 0
        for match in CALL.finditer(code):
            line += code.count("\n", previous, match.start())
            previous = match.start()
            if match[1] in sites:
                sites[match[1]].append({"path": relative, "line": line})
    return sites


def inventory(repo, source):
    raw = (repo / CATALOG).read_bytes()
    catalog = json.loads(raw)
    header = next(h for h in catalog["headers"] if h["origin"]["path"] == HEADER)
    digest = hashlib.sha256((source / HEADER).read_bytes()).hexdigest()
    if digest != header["origin"]["sha256"]:
        raise ValueError(f"{HEADER} does not match {CATALOG}")
    declarations = set(header["declaration_ids"])
    functions = [
        f for f in catalog["functions"] if declarations.intersection(f["declaration_ids"])
    ]
    sites = call_sites(source, (f["id"] for f in functions))
    return {
        "catalog": {"path": CATALOG, "sha256": hashlib.sha256(raw).hexdigest()},
        "header": {"path": HEADER, "sha256": digest},
        "profile": catalog["profile"]["id"],
        "scope": (
            "Call spellings in C sources except test_*, perf_* and src/lib/util/crypto_*. "
            "Conditional branches are included."
        ),
        "functions": [
            {"id": f["id"], "signatures": f["signatures"], "calls": sites[f["id"]]}
            for f in functions
        ],
        "nonfunction_declaration_ids": [
            d["id"] for d in catalog["declarations"]
            if d["id"] in declarations and d["kind"] != "FunctionDecl"
        ],
        "nonfunction_surface_ids": [
            s["id"] for s in catalog["surfaces"]
            if s.get("header") == HEADER or declarations.intersection(s.get("declaration_ids", []))
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repository", "source", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    repo, source, out = (p.resolve() for p in (args.repository, args.source, args.output))
    for root in (repo, source, Path(__file__).resolve().parents[1]):
        if out.is_relative_to(root) or root.is_relative_to(out):
            parser.error("output overlaps source")
    result = inventory(repo, source)
    out.mkdir(parents=True, exist_ok=False)
    (out / "consumers.json").write_text(json.dumps(result, indent=2) + "\n")
    functions = result["functions"]
    print(json.dumps({"functions": len(functions), "calls": sum(len(f["calls"]) for f in functions)}))


if __name__ == "__main__":
    main()
