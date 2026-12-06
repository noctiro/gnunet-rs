# Accepted stream source component

Replay this Darwin component comparison on the revision bound by
[`test-inventory.json`](test-inventory.json).

## Usage

```sh
python3 -B tools/reference/accepted-stream/verify.py \
  --repository /absolute/repo --source /absolute/pinned-gnunet \
  --reference /absolute/normal-arm-build/build-result.json \
  --output /absolute/fresh-external-output
```

The verifier adds the probe to a copied workspace and checks that existing
dependencies, features and locked versions are unchanged. Review the inventory
before running it against another source revision.

The canonical streams must match; the raw wrappers record native option
differences. The Rust runtime accepts valid descriptors above C's select
ceiling. Results cover the inventoried Darwin cases, not other Unix targets
or complete SERVICE/PROGRAM lifecycles.
