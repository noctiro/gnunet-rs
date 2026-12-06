#!/usr/bin/env python3
"""Export one direct IPv4 DHT peer direction as reviewed release evidence."""

import argparse
from pathlib import Path

from dht_receipt import assemble
import dht_peer_evidence as dht
import release as gate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("assemble",))
    for name in ("evidence-root", "rust-build", "run", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reference-source", type=Path)
    parser.add_argument("--direction", choices=tuple(dht.PEER_DIRECTIONS), required=True)
    args = parser.parse_args()
    print(assemble(dht, args.evidence_root, args.reference_source, args.rust_build, args.run,
                   args.output, dht.PeerSlot(args.direction)))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, gate.Invalid) as error:
        raise SystemExit(f"DHT peer receipt refused: {error}")
