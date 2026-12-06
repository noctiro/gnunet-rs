#!/usr/bin/env python3
"""Export one Linux DHT SQLite restart comparison as reviewed evidence."""

import argparse
from pathlib import Path
from dht_receipt import assemble as assemble_evidence, load_review
import dht_sqlite_evidence as dht
import release as gate


def profile_inputs():
    return load_review(dht.RestartSlot(dht.CacheMode.TEMPORARY, "C-to-Rust")).implementation_inputs()


def assemble(root, source, rust_build, run, output, selection):
    return assemble_evidence(dht, root, source, rust_build, run, output, selection)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path)
    parser.add_argument("--direction", choices=dht.DIRECTIONS, required=True)
    parser.add_argument("--cache-mode", choices=tuple(mode.value for mode in dht.SQLITE_MODES),
                        default=dht.CacheMode.TEMPORARY.value)
    args = parser.parse_args()
    selection = dht.RestartSlot(dht.CacheMode(args.cache_mode), args.direction)
    print(assemble(args.evidence_root, args.reference_source, args.rust_build, args.run, args.output, selection))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"DHT SQLite receipt refused: {error}")
