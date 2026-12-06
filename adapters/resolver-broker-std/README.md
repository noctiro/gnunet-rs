# Shared Resolver broker

This package owns one process Resolver domain using official Resolver IPC.
`Context` clones share bounded requests, IDs, configuration, backoff and MQ state;
one caller-driven `Driver` owns physical I/O. PROGRAM can supply the selected
configuration and clock to all CLIENT, ARM and STATISTICS consumers.

## Public interfaces

`broker` returns the shared `Context` and its unique `Driver`. Construction creates
no socket, task or runtime. The caller drives that owner alongside client hosts.
A callback `Delivery` borrows its original query until return. `Query` and native
CLIENT resolution subscriptions preserve original cancellation authority.

```rust
use gnunet_resolver_broker::{broker, native_profile, Limits, LiveConfiguration, SystemClock};
use std::sync::Arc;

// `configuration` belongs to the embedding program.
let (context, driver) = broker::<32, 4096>(
    LiveConfiguration::new(configuration),
    Limits::default(),
    native_profile()?,
    Arc::new(SystemClock),
)?;
```

Pass `context.resolution_context()` to configured client constructors and retain
the returned driver. Admission reserves one FIFO credit and the original frame.
Only the driver advances the cursor; an expired query can still hold credit
until its queued bytes settle. External callers cannot take the internal lookup
reservation. A reverse-result `Delivery` retains the validated reply buffer
through its callback. Dropping a wait preserves the query; dropping `Query`
cancels its subscription. Driver Drop closes the socket and reports `OwnerLost`.

## Configuration and lifetime

`[resolver]` selects native local IPC through `UNIXPATH` or a directly addressable
TCP `HOSTNAME`/`PORT`. Resolver endpoint selection cannot recursively depend on
that same Resolver. Direct local-only CLIENT constructors need no DNS domain.
The broker does not substitute system DNS when a required Resolver fails.

Successful CLIENT TCP establishment retains its DNS drain lease until original
END/timeout or connection destruction. Cancellation does not replay requests or
retarget an already admitted connection. `Context::connect` replaces the selected
configuration; `connect_live` retains a shared mutable store. Admission observes
current policy without resetting retry backoff. A new connection retains the
selected store for its own retries. The driver uses the caller's logical clock
for request expiry and Tokio time for its native wait budget.

## Resolver client example

The [resolver example](examples/resolver.rs) drives a broker query
and its `Driver` together. From the workspace root, pass a GNUnet configuration,
mode and lookup value:

```sh
cargo run --locked -p gnunet-resolver-broker --example resolver -- gnunet.conf forward4 example.org
```

Modes are `forward`, `forward4`, `forward6`, `reverse`, `numeric-reverse`,
`cancel-first` and `cancel-before`. The example bounds forward names to 1024
bytes and writes one byte at a time. The
[macOS comparison script](examples/resolver_oracle.py) uses this
example, an unchanged C Resolver build and a private Unix socket. Its sandbox
disables outbound IP, so it exercises local hosts, cancellation and fallback
without requiring recursive DNS.

## Native verification

Resolver stream, retry, clock and multi-host suites use real native local/TCP
peers. [Local fixture ownership](tests/support/local.rs) pairs each native listener
with its original path guard; [private roots](tests/support/directory.rs) are shared
across suites. The same stream contracts compile on Windows and Unix systems.
Error-retention cases compare against a real failed native connection, preserving
both its error class and OS code across retry/clock failures.

```sh
cargo test --locked -p gnunet-resolver-broker --all-features
```

## Reference verifier

The [reference inventory](inventory.json) records source anchors. The
[reviewed witness profiles](tools/witnesses.json) record the source layout
used by [the historical C comparison](tools/verify.py). Replay them on the
matching source revision. Current release comparisons use the
[external release criteria](../../spec/gnunet/external/RELEASE.md).
