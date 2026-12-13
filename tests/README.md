# Testing

## Verification commands

Run from the repository root with the pinned toolchain. Choose the affected
package or the smallest applicable verification group.

With the [task runner](../tools/README.md#task-runner), use `just test PACKAGE`
for one package and `just verify GROUP` for any group below. `just check` runs
`source`, `just lint` runs `lint`, and `just test` without a package runs the
full `test` group. `just fmt` formats the main workspace; `just verify format`
checks all tracked workspaces without editing them.

| Command | Scope |
| --- | --- |
| `cargo test -p PACKAGE --locked` | One package |
| `cargo xtask verify source` | Formatting, architecture, lint policy and recorded external status |
| `cargo xtask verify native` | Portable tiers, isolated native builds, Clippy, rustdoc and workspace tests |
| `cargo xtask verify native-checks` | Native verification without workspace tests |
| `cargo xtask verify format` | Formatting in each workspace with a tracked lockfile |
| `cargo xtask verify lint` | Native Clippy and rustdoc |
| `cargo xtask verify tools` | Python syntax and tool tests |
| `cargo xtask verify profiles` | Isolated adapter, service, SDK and CLI feature selections |
| `cargo xtask verify portable` | Portable core features and facade allocation tiers |
| `cargo xtask verify runtime` | IPC, service, storage, startup and recovery scenarios |
| `cargo xtask verify test` | Workspace tests with all native features, including runtime scenarios |
| `cargo xtask verify embedded` | [Embedded compilation](#embedded-compilation) and 32-bit Clippy for TCP and SETU |
| `cargo xtask verify postgres` | Storage, restart and transaction tests; set `GNUNET_TEST_POSTGRES_DSN` to a newly created disposable database |

`cargo xtask verify` runs source, tool, native and embedded checks. Use the
separate [C comparison commands](#official-c-comparisons) for reference checks.

Use Clippy on the target and features that activate a
[lint exception](../ARCHITECTURE.md#lint-exceptions):

```sh
cargo clippy -p PACKAGE --lib --target TRIPLE --locked \
  --no-default-features --features FEATURES -- -D warnings
```

Select `--bin`, `--test` or `--example` for exceptions outside the library.
Check both sides of a changed `cfg_attr`; `cargo check` does not evaluate
Clippy expectations.

Use [native test fixtures](native-fixtures/src/lib.rs) for private files and
sockets. Keep the fixture alive until its services and sockets close. Put fixed
names inside the owned directory rather than deriving unique paths from the
clock or process ID. Check socket options on the original socket; a port can
belong to another process as soon as it is released.
`TMPDIR=/private/tmp` can shorten macOS socket paths for tools that use the
system temporary directory.

## Logs and failure results

```sh
cargo xtask verify native --log-dir target/ci/native
```

Every verification group accepts `--log-dir`. Each run writes per-command
logs and an incremental `result.json`; `running` means the run did not
finish. Keep generated evidence under `target/`.

## Continuous integration

The [quality workflow](../.github/workflows/quality.yml) reports its combined
result in `ci-complete`. Native checks, macOS and FreeBSD interoperability, and
desktop release packaging share the
[desktop profiles](../tools/ci/desktop/profiles.json).

| Target | Coverage |
| --- | --- |
| Linux and macOS | Native checks and workspace tests on x86_64 and ARM64 |
| Windows | Native checks, workspace tests and desktop tooling on x86_64 and ARM64 |
| FreeBSD | Native checks and tool tests as an unprivileged user in x86_64 VMs |
| NixOS | [Package and service VM tests](../.github/workflows/nixos.yml) |
| Embedded | [Cortex-M0, Cortex-M4 and RV32IMAC](#embedded-compilation) |
| Android, Apple and OpenHarmony | SDK packages and [platform consumers](../platform/sdk/README.md) |

See the [release criteria](../spec/gnunet/external/RELEASE.md) for release runs.

## Python controls and reference tooling

```sh
python3 -B tools/check_tools.py --list
```

Use Python 3.11 or newer with assertions enabled. The Windows matrix runs the
desktop group. Failed checks leave their report and logs under `target/tool-controls/`.

## Embedded compilation

The [standalone fixture](embedded/noalloc/) uses caller-owned storage for
STATISTICS framing, GNS cryptography, signed HELLOs, resolver requests, the
CORE handshake's first flight and MESSENGER hosting and checkpoint recovery.
Its `block-plugins` feature tests revocation proof hashing with caller-supplied
Argon2 storage. The embedded checks compile the fixture and the `gnunet`
facade on Cortex-M0, Cortex-M4 and RV32IMAC. The dependency guard excludes
allocator and host-runtime features.

```sh
xargs rustup target add -- < tests/embedded/targets.txt
cargo xtask check-noalloc
cargo xtask verify embedded
```

## Official C comparisons

Use the [official baseline](../spec/gnunet/compatibility.md#reference-versions)
for protocol and STATISTICS checks and the
[configuration oracle](../adapters/config-std/UPSTREAM.md) for configuration:

```sh
GNUNET_REFERENCE_SOURCE=/path/to/protocol-source \
GNUNET_CONFIG_REFERENCE_SOURCE=/path/to/configuration-source \
cargo xtask verify reference
```

For installed programs, see the
[STATISTICS daemon comparison](../tools/reference/README.md#compare-statistics-clients-and-services)
and the [other reference profiles](../tools/reference/README.md).
The [official workflow](../.github/workflows/official-reference.yml) checks raw
results in the comparison job. See [Release acceptance](../spec/gnunet/external/RELEASE.md)
for candidate reports.

## Specialized profiles

| Area | Guide or harness |
| --- | --- |
| STATISTICS activation | [Activation contract](../apps/gnunet-service-statistics/ACTIVATION.md) |
| HELLO | [Reference profiles](../crates/gnunet-hello/UPSTREAM.md) |
| GNS cryptography | [Reference profile](../crates/gnunet-gnscrypto/UPSTREAM.md) |
| Session crypto | [Sources](../crates/gnunet-session-crypto/UPSTREAM.md), [HPKE](../crates/gnunet-session-crypto/HPKE.md), [GCM](../crates/gnunet-session-crypto/GCM.md) |
| Resolver | [Host tools](../adapters/resolver-std/tools/verify.py) |
| ARM | [Client tools](../adapters/arm-client-std/tools/verify.py), [service core](../crates/gnunet-arm-service-core/README.md) |
| Conversation | [Controller](../tools/reference/CONVERSATION.md) |
| Apple DNS Proxy | [Site-local TCP fixture](native-fixtures/apple-dns/README.md) |
| Performance | [C and Rust comparisons](../tools/performance/README.md) |
