# External inventory tools

To compare registry assignments and source references when updating the C
baseline, run the scanner on each checkout and review the JSON diff:

```sh
mkdir -p target
python3 -B tools/external-contracts/scan.py --source /path/to/gnunet \
  --output target/reference-scan.json
```

The scan finds lexical candidates. Update semantic requirements in the
[release inventory](../../spec/gnunet/external/README.md).

## Release evidence

CI checks daemon, STATISTICS and Resolver results against their original files.
On failure, `official-daemon-diagnostics` contains the build and comparison logs.
Use the [release checker](../../spec/gnunet/external/RELEASE.md#checker-modes)
for self-contained bundles that need to leave the producing job.

## STATISTICS WATCH

`statistics_watch_initial.py` checks the initial numeric WATCH result in
both directions over private Linux Unix IPC. Each case binds its own client,
service, build records, live process images, exits, configuration, input SET
frame and numeric WATCH transcript. Either direction can be checked on its own.

On the producing Linux host, keep the active
[official C build and staged prefix](../reference/README.md#build-the-reference-programs)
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
  --output target/statistics-watch-evidence
```

Assembly writes a new evidence bundle with one receipt per selected `--capture`,
an index and the required files. To include the signed GNU package, run the two
directions against the [package build](../reference/README.md#signed-gnu-package)
with the same Rust binaries, then add their `--capture` entries. For a
package-only bundle, omit `--reference-source`. Assembly selects the origin
from the C build record. The gate checks each origin and direction separately.
The signed package runs on release tags and manual workflow runs.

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
    --storage-interchange "$direction" --capture-linux-images --output "$storage_run/$direction" || exit
done
python3 -B tools/external-contracts/statistics_persistence_receipt.py \
  --evidence-root "$gnunet_ref" --reference-source "$gnunet_ref/source" \
  --rust-build "$watch_build/C-to-Rust/build-result.json" \
  --run "$storage_run/C-to-Rust/result.json" --run "$storage_run/Rust-to-C/result.json" \
  --output target/statistics-storage-evidence || exit
```

## RESOLVER lookups

These Linux profiles check IPv4 and IPv6 through the original private Unix
connection in each C/Rust direction. Forward lookups use the pinned hosts file
without sending DNS. Reverse lookups send PTR queries to the private loopback
nameserver, and the client must print the unique name in the captured reply.
Both profiles retain the connected Unix socket, peer credentials, process
images and normal daemon exits.

CI [reuses the same Rust binaries](../ci/reference/resolver_evidence.py) for
both forward and reverse lookups.

Use a clean Rust checkout and an
[official C build](../reference/README.md#build-the-reference-programs) prepared
with `--with-resolver`. The capture needs a private loopback namespace and a
host that permits `pidfd_getfd` on the harness's own client. Run it on a Linux
test runner with the repository's namespace setup.

```sh
resolver_tool=tools/external-contracts/resolver_forward_hosts_receipt.py
resolver_build="$gnunet_ref/resolver-rust"
resolver_run="$gnunet_ref/resolver-run"
rust_service=$(python3 -B "$resolver_tool" build-rust C-to-Rust --output "$resolver_build") || exit
rust_client=$(python3 -B "$resolver_tool" build-rust Rust-to-C --output "$resolver_build") || exit
sh tools/ci/reference/with-private-network.sh resolver \
  /usr/bin/python3 -B tools/reference/resolver_daemons.py --capture-forward-connections \
  --reference "$gnunet_ref/build/build-result.json" --rust-service "$rust_service" \
  --rust-client "$rust_client" --output "$resolver_run" || exit
python3 -B "$resolver_tool" assemble \
  --evidence-root "$gnunet_ref" --reference-source "$gnunet_ref/source" \
  --rust-build "$resolver_build" --run "$resolver_run/result.json" \
  --output target/resolver-forward-hosts-evidence
```

For reverse PTR, use a new run directory, replace `--capture-forward-connections`
with `--private-dns --capture-reverse-connections`, and pass `--profile reverse-ptr`
to `assemble` with its own output directory. Reuse the installed binaries above.

To capture the signed GNU release, use the
[package build](../reference/README.md#signed-gnu-package) and a new run
directory. Supply its `result.json` as another `--run`. Omit
`--reference-source` for a package-only export.

## CORE self delivery

Over private Linux Unix IPC, the CORE caller checks its identity against
`gnunet-pils`, sends one message to
itself and observes the exact payload and the empty monitor snapshot terminator.
The two directions use the official C public API probe with the Rust daemon,
or the native Rust API probe with the official C daemon. Both use the official C
PILS and STATISTICS daemons. The adapter checks exact actor images, build
records, process exits and private runtime cleanup.

On Linux, keep the official C build and the recorded Rust build under a
common evidence root. From a clean Rust checkout, build just the CORE actors:

```sh
python3 -B tools/ci/reference/daemon_suite.py build \
  --profile core --record-build core --target-dir "$evidence/core-rust" \
  --build-logs "$evidence/build-logs"
```

Run the [CORE comparison](../reference/README.md#compare-local-core-delivery)
with `--capture-linux-images`, the binaries in `$evidence/core-rust/debug`
and the `bin-gnunet-service-core.jsonl` and `example-native-core-probe.jsonl`
logs in `$evidence/build-logs`. Assemble each direction and origin separately:

```sh
python3 -B tools/external-contracts/core_self_receipt.py assemble \
  --evidence-root "$evidence" --reference-source "$gnunet_ref/source" \
  --rust-build "$evidence/build-logs/core-local-self/build-result.json" \
  --run "$evidence/core-pinned/result.json" --direction C-to-Rust \
  --output "$evidence/core-pinned-c-to-rust"
```

Omit `--reference-source` for a signed GNU package run.
