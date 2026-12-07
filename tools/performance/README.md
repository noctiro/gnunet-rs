# Performance comparisons

Use [GNUnet C and Rust performance](../../.github/workflows/performance.yml)
in GitHub Actions to build release actors from the
[pinned C baseline](../../spec/gnunet/compatibility.md#reference-versions) and
the selected Rust revision. Each job compares both on the same runner and
uploads `summary.md`, raw trials and one set of build records per suite. Start
with `base32` or select the workload affected by a change. Use `all` for a broad
comparison.

| Workflow selection | Verified workload |
| --- | --- |
| `base32`, `ecc` | Installed commands under Hyperfine: Base32 encode/decode at two sizes; Ed25519 public key derivation from one or 1,024 fixed seeds. |
| `ipc` | Startup, idle and serial/concurrent operations across STATISTICS (including WATCH and connection churn), PILS, CORE, CADET, DATASTORE (including reopen), PEERSTORE, NAMECACHE, NAMESTORE and IDENTITY. Includes installed STATISTICS and PILS client comparisons. The Linux x86-64 job adds NAT and RESOLVER. |
| `nat` | Manual IPv4 and IPv6 registrations over local IPC. |
| `arm-lifecycle`, `arm-on-demand` | Start, stop, restart and socket activation with the same official STATISTICS child. Check a persisted value after reactivation. |
| `fs-scan`, `fs-content`, `fs-publish`, `fs-download` | Directory scanning without metadata extraction, offline content encoding, local SQLite publication and local retrieval. The retrieval workload uses one common Rust downloader. |
| `gns-local`, `gns-delegated` | Private IPv4/IPv6 records and PKEY/EDKEY delegations. The local profile also times both installed clients. |
| `dht-cache`, `dht-put-get` | Exact hits in heap and SQLite caches, or a local write and readback for each unique key. |
| `tcp-peers`, `udp-peers`, `tcp-mixed`, `udp-mixed`, `tcp-paced`, `udp-paced` | IPv4 and IPv6 connection setup and acknowledged CORE traffic between matched or mixed peers, including fixed offered loads. |
| `ipc-allocations`, `fs-allocations`, `peer-allocations` | Separate Valgrind DHAT runs for STATISTICS and DATASTORE, the FS scan helper, or TCP and UDP peers. |

The portable CLI, IPC and FS workloads run on Linux and macOS (x86-64 and
ARM64) and in FreeBSD guests. Private-network and heap comparisons use Linux
x86-64. Windows has no configured C comparison. Peer FS transfer is outside
the local FS workloads.

## Run a comparison

Use Python 3.11 or later, a short resolved `TMPDIR` for Unix socket paths
(`/private/tmp` on macOS), and an
[official C build receipt](../reference/README.md#build-the-reference-programs)
produced with `--build-type release`. FreeBSD service measurements also need
`psutil`. Use a fresh output directory under `target/` per run.

For example, add `--with-ecc` when building the C reference, then run both ECC
batch sizes with Hyperfine 2.x:

```sh
python3 -B tools/ci/performance/cli_cases.py --workload ecc \
  --reference /path/to/c-build/build-result.json \
  --hyperfine "$(command -v hyperfine)" --output target/performance/ecc
```

The [CLI](../ci/performance/cli_cases.py), [IPC](../ci/performance/local_ipc.py)
and [FS](../ci/performance/fs_cases.py) runners build the required Rust apps.
The NAMECACHE, DHT and CORE suites each use one temporary C driver. CORE
shares its driver across TCP and UDP. Standalone comparisons build their own
driver when no `--c-driver-build` is supplied.
Use `--reference-options` on the selected runner to print its C build switches.
For an individual profile in [compare/](compare/), use its `--help` and
[build_actor.py](compare/build_actor.py) to capture optimized Rust receipts.
Keep the original C receipt and Rust receipts with their Cargo logs alongside
any results you want to retain. Rebuild the Rust receipt if the executable
changes. Use a clean revision for publishable results.

### Direct peer comparison

The [peer runner](../ci/performance/peer_cases.py) uses a loopback-only Linux
network namespace. Build C with `--with-peer-tcp` or `--with-peer-udp` and
provide optimized receipts for Rust `gnunet-node` and `gnunet-hello`. For a
mixed profile, compare receivers within the same sender group. The resource
figures include both peers.

Goodput counts acknowledged payload bytes. Check on-time completions,
backpressure and offers missed by the driver before interpreting paced
latency. A high driver miss rate means the offered load was not delivered.

## Read the results

To render results outside CI:

```sh
python3 -B tools/performance/compare/summary.py --require-primary-metrics \
  target/performance/ecc/ecc-1 target/performance/ecc/ecc-1024
```

- Compare within one runner and use paired Rust/C ratios. Inspect trial coverage
  and spread before drawing conclusions; CPU ratios may be unavailable below
  counter resolution. Repeat on an idle host for capacity or regression claims.
- Command time includes launch, parsing, workload and exit. Hyperfine checks
  exit status during timing; the harness verifies output before and after
  each trial. Persistent service loads exclude warmup and worker connection
  setup; churn includes reconnecting. Inspect driver CPU and the report's
  storage policy before attributing differences to the service.
- Service resources cover the named process group. Sampled RSS peaks are
  distinct from lifetime high water and may miss brief residency. Group RSS
  can count shared pages twice; Linux endpoint PSS apportions them. macOS
  physical footprint uses a different accounting measure. CLI peak RSS
  covers one invocation, not simultaneous service residency.
- DHAT measures allocations and live heap under instrumentation. Use native
  trials for timing and compare heap peaks per process.

Strict summaries require matched primary metrics, without setting a regression
threshold. See [release acceptance](../../spec/gnunet/external/RELEASE.md#performance-acceptance)
for publishing requirements.
