# Native NSE host

This adapter drives the pure NSE owner through native CORE/PILS clients, local
subscribers and an exact raw8 proof store. It uses the verified PILS key and
matching CORE INIT_REPLY before activating an identity.

## Public interfaces

`Host` owns original client streams, operation leases, proof work and subscribers.
Callers supply `Instances`, `Ports`, `Limits`, the canonical `RuntimeClock` and
service access policy. `drive` performs bounded fair turns; dropping a waiting
future retains partial cursors, original attempts and cooperative yield state.
Permanent closure cannot be reversed by clock or backend recovery.

`startup::{foreground,foreground_with_clock}` binds configured or inherited
listeners. `foreground_listening_with_clock` consumes completed listeners and
accepts a separate original readiness future. Unix callers may use the
`foreground_prepared*` APIs around an explicit identity transition. Embeddings
must already have the configured account; these APIs never change identity.
The configurable entry points take `ForegroundHooks` for readiness, shutdown,
socket events and admission diagnostics. The driver's diagnostic port reports
admission failures and monitors the destination while NSE runs and closes.

`startup::serve_embedded` selects the node's original private IPC sources and
absolute raw8 proof path. Its callback follows matching CORE/PILS activation
and a usable proof store. Proof search can continue after readiness. Complete
the stop future and keep driving the service until native sources retire and
pending proof progress is flushed.

The [standard executable](../../apps/gnunet-service-nse/) selects native startup,
logging, stop subscriptions and a concrete STATISTICS publisher.

## Configuration and work

Official defaults are `WORKBITS=15`, `INTERVAL=1h` and `WORKDELAY=5ms`.
`PROOFFILE` selects raw8 persistence. Node-wide `[PILS] PROFILE` selects
`reference029`/`reference-0.29.1` or the official conditional `deterministic`
profile before private resources or native-client admission. Verification never
falls back to another profile.

One native worker evaluates one slice at a time, with one to four proof
candidates per slice (default one). The foreground verifies the work still
belongs to its current identity before accepting the result, then waits
`WORKDELAY` before the next slice. Checkpoints coalesce for one second by
default; discovery and clean shutdown flush immediately. With positive `WORKBITS`,
a missing proof file starts the search at zero. Stored proofs are checked against
the selected identity.

The host uses its existing clock listener and one reusable native timer for
both the selected alarm and the caller's wait deadline. A timer wake only
requests a new poll. The host checks the absolute alarm against a fresh clock
sample, so a rollback or a canceled wait cannot advance a proof round.

## Native proof storage

The host uses the shared [proof store](../nse-proof-std/README.md), exposed
as `proof::Store`. After uncertain publication the host retires its identity
and physical outputs. `recover_backend` must settle that original publication
before fresh CORE/PILS agreement can reactivate the identity.

`Report::commits` and `Progress::Committed` report file-sync/publication/readback
completion. `Report::directory_sync` and `Store::directory_sync` separately report
the [native naming barrier](../native-std/API.md#anchored-filesystem-operations).

## Streams and cancellation

Each START321 belongs to its original subscriber. Native slots grow with
admission, and only ready streams are polled. Estimates323 retain the original
notification ID and partial cursor; a full native write acknowledges it and
can return the frame allocation for reuse. Later revisions and START refreshes
coalesce behind the original output.

NSE offers floods to destinations in rotating order. A blocked destination
keeps its frame ready while other destinations can send. The host encodes a
frame after checking CORE capacity and correlates its terminal outcome by the
original CORE send ID. A refusal releases the NSE lease without a submission.

Rotation or PILS loss invalidates old logical effects, closes CORE output and
subscribers, cancels original PILS operations and retires alarms before a new
identity commits. CORE loss retires its original peer scopes without replaying
old sends. Each caller turn also drives the shared Resolver even when host work
is ready; Resolver progress cannot skip the host.

## Readiness, diagnostics and statistics

The driver notifies readiness only after actual activation and the ready observer.
It polls the original notification once with a fixed ten-second native deadline,
the same shutdown future and permanent diagnostic-failure latch. Failure reaches
normal host, statistics and Resolver cleanup; binding alone cannot signal ready.

`statistics::{Statistics,StatisticsFactory}` supplies concrete error, report and
driver types without coupling the NSE host to a statistics protocol package.
The executable injects the shared ten-key `Producer` on the same Resolver and
clock. Native guards precede canonical waits; publisher failure fences only that
publisher, preserving unknown deltas without replay on a replacement source.
Successful shutdown has one bounded final publisher drain before Resolver
retirement. Failed service/diagnostics abort it and retain independent cleanup
errors. A statistics deadline cannot force-cancel a synchronous proof operation.

See the [compatibility contract](../../spec/gnunet/compatibility.md) for external
interoperability and qualification requirements.
