# External inventory tools

`verify.py` checks the reviewed external inventory in
[`spec/gnunet/external`](../../spec/gnunet/external/README.md). It has no dependency
on C helper classifications or Rust API names. It never grants conformance
credit. `--strict` reports that whole-project interoperability remains pending.

`tests.py` exercises omission, false-credit, whole-owner downgrades, topology
substitution, numeric aliases, zero-token sources, C line splicing, source
drift and safe input paths. These controls also run in the xtask Rust test suite.

`scan.py` collects conservative source candidates and hashes, retaining original
physical lines. It does not evaluate the preprocessor, build activation or
complete semantic protocols. C/header/generated/non-C and third-party protocol
review remains necessary.

`capture.py --source SOURCE --output NEW.json` captures a discovery proposal into
a new file. It refuses to replace an existing output and never updates a
reviewed requirement lock. Compare and review the old/new protocol requirement
delta before accepting any proposal. Regeneration is not a release check.

`release.py` implements `cargo xtask check-conformance` and
`check-external-release`. Repeat `--evidence-bundle ROOT` to check independent
exports together. Each root supplies its own `index.json` and artifacts. See the
[release criteria](../../spec/gnunet/external/RELEASE.md).
`release_tests.py` exercises the checker with synthetic artifacts.

## STATISTICS WATCH

`statistics_watch_initial.py` checks the initial numeric WATCH result in
both directions over private Linux Unix IPC. Each case binds its own client,
service, build records, live process images, exits, configuration, input SET
frame and numeric WATCH transcript. Either direction can be checked on its own.

On the producing Linux host, keep the active
[official C build and staged prefix](../reference/README.md#build-statistics)
under one evidence root. Keep the reference checkout and native toolchain
available. The Rust build uses the installed toolchain and cached dependencies:

```sh
watch_tool=tools/external-contracts/statistics_watch_receipt.py
watch_build="$gnunet_ref/watch-rust"
watch_run="$gnunet_ref/watch-run"
for direction in C-to-Rust Rust-to-C; do
  case "$direction" in
    C-to-Rust) actor=--rust-service ;;
    Rust-to-C) actor=--rust-statistics ;;
  esac
  rust_binary=$(python3 -B "$watch_tool" build-rust "$direction" --output "$watch_build") || exit
  python3 -B tools/reference/statistics_daemons.py \
    --reference "$gnunet_ref/build/build-result.json" "$actor" "$rust_binary" \
    --watch-initial "$direction" --capture-linux-images --output "$watch_run/$direction" || exit
done
python3 -B "$watch_tool" assemble \
  --evidence-root "$gnunet_ref" --reference-source "$gnunet_ref/source" \
  --capture C-to-Rust "$watch_run/C-to-Rust/result.json" "$watch_build/C-to-Rust/build-result.json" \
  --capture Rust-to-C "$watch_run/Rust-to-C/result.json" "$watch_build/Rust-to-C/build-result.json" \
  --output target/statistics-watch-evidence || exit
GNUNET_REFERENCE_SOURCE="$gnunet_ref/source" \
  cargo xtask check-conformance --evidence-bundle target/statistics-watch-evidence
```

Assembly writes a new evidence bundle with one receipt per selected `--capture`,
an index and the required files. To include the signed GNU package, run the two
directions against the [package build](../reference/README.md#signed-gnu-package)
with the same Rust binaries, then add their `--capture` entries. For a
package-only bundle, omit `--reference-source`. Assembly selects the origin
from the C build record. The gate checks each origin and direction separately.
The `daemon-reference` CI job publishes successful slots in
`statistics-watch-release-evidence`; the signed package runs on release tags
and manual workflow runs.

## STATISTICS database exchange

The Linux profile sets a persistent and a transient counter over private Unix
IPC. After the writer exits normally, the reader starts with the unchanged
official SET dump and returns only the persistent counter. The adapter checks
socket peer credentials, live daemon images, both database copies and the
recorded IPC. This profile covers graceful shutdown and startup recovery.

Reuse the official C build from the WATCH setup. Set `rust_service` to the
path printed by `build-rust C-to-Rust`.

```sh
storage_run="$gnunet_ref/storage-run"
for direction in C-to-Rust Rust-to-C; do
  python3 -B tools/reference/statistics_daemons.py \
    --reference "$gnunet_ref/build/build-result.json" --rust-service "$rust_service" \
    --storage-interchange "$direction" --output "$storage_run/$direction" || exit
done
python3 -B tools/external-contracts/statistics_persistence_receipt.py \
  --evidence-root "$gnunet_ref" --reference-source "$gnunet_ref/source" \
  --rust-build "$watch_build/C-to-Rust/build-result.json" \
  --run "$storage_run/C-to-Rust/result.json" --run "$storage_run/Rust-to-C/result.json" \
  --output target/statistics-storage-evidence || exit
```

Check the two exports in one report:

```sh
GNUNET_REFERENCE_SOURCE="$gnunet_ref/source" cargo xtask check-conformance \
  --evidence-bundle target/statistics-watch-evidence \
  --evidence-bundle target/statistics-storage-evidence
```

The `daemon-reference` CI job publishes `statistics-storage-release-evidence`
separately and checks all selected STATISTICS slots in the combined report.
