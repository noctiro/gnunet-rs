# STATISTICS clock, queue and I/O comparison

This component test compares C and Rust STATISTICS client behavior with a
controlled clock, scheduler and write outcomes.

## Usage

Run from the repository root with a fresh output path:

```sh
python3 tools/reference/statistics-clock/run.py \
  --repository /absolute/path/to/gnunet-rs \
  --source /absolute/path/to/clean-pinned-gnunet \
  --reference /absolute/path/to/normal-build/build-result.json \
  --output /absolute/path/to/results/statistics-clock
```

Use the clean pinned v0.29.1 source and its normal build receipt from the
test platform. Keep in-repository output under `target/`. The runner compiles
unchanged C callbacks with `-O2` and `-O0 -fwrapv` and checks that their rows
match. The generated Rust crate uses the production owner and ports; the
finite I/O tests substitute a scripted connection. Pass `--rust-only` and
omit the C inputs to test the generator without a C comparison.

The comparator checks backoff and END reset, partial writes and retry,
immutable pending envelopes, fatal first write and the saturated destroy
deadline. These are component observations; daemon confirmation and disk
durability require the separate [socket and daemon checks](../README.md#compare-statistics-clients-and-services).

To test the comparator against stored fixtures:

```sh
python3 tools/reference/statistics-clock/selftest.py
```

Pass `--c-trace` and `--rust-output` to use fresh results instead, and
`--output` to write the control report.
