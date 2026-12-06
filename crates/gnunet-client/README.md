# Official STATISTICS clients

The `statistics` module provides GET sessions and connection-local WATCH
ownership. It exposes the [shared STATISTICS codec](../gnunet-wire/src/official/statistics.rs)
used by both the client and service. The `statistics_handle` module implements
the long-lived service handle from GNUnet v0.29.1 `gnunet_statistics_service.h`.

## Public interface

The core is `no_std` and performs no I/O. `StatisticsHandle<A, N, W, WW, T>`
bounds action slots, owned name bytes, live logical watches, lifetime wire WIDs
in one connection, and GET reservations. The default storage is inline. Hosted
owners can select `HeapNames` and set an outbound frame budget at construction.
The host adapter resolves configuration, supplies time and drives sockets.

`new(subsystem, enabled)` is lazy and returns None for disabled statistics. `set` and `update` report Queued/Coalesced/Noop, never remote execution. Pending
setters with identical case-sensitive names coalesce across intervening GETs. Absolute sets replace; signed updates add with unsigned wrapping or clamp an
absolute value at zero. Latest persistence wins. Calling update(0) is a no-op;
nonzero updates that merge to zero still produce a relative SET. The pinned C
source stores a two-second setter timeout but never enforces it, so this owner
has no invented automatic setter expiry.

`get` returns a generational local ID. Cancelling a queued request removes it;
cancelling a current request suppresses callbacks while retaining its original
stream tombstone until END. Iterator Abort suppresses later rows but still
allows the successful END continuation. A disconnect after iterator Abort
suppresses that continuation, as in C. `GetCompletion` capacity is reserved at
admission, so END or failure cannot silently lose ownership. The host must
consume completions; cancellation and interrupted aborted iterations do not
manufacture one. `owns_get` and `get_callbacks_enabled` distinguish retained
stream state from callback authority.

`watch` returns a stable logical subscription ID. Canceled queued registration
copies can still consume a connection WID, but those WIDs map to tombstones. A new virtual connection discards stale queued registration copies and appends
live subscriptions in original registration order after pending non-watch
work. Fresh wire WIDs map to logical IDs independently of cancelled holes or
reused slots. Watch callback names come from the original registration.
Inline owners use `watch_selector` with caller scratch; hosted owners can use
`retain_watch_names` to keep the existing name bytes alive during a callback.
WATCH_VALUE's raw flags and reserved field remain available; persistence
follows the service's bit 2.

The host boundary owns at most two immutable envelopes. `next_request` encodes
and admits only after the host preflights its buffer/queue. A first partial or
EAGAIN send attempt marks the front envelope irreversible; a complete first
write can call `on_frame_written` directly. These events are distinct from
remote execution. Initial socket connection retries retain the same virtual MQ,
current GET and encoded envelopes. A failed established connection retires its
epoch, fails a non-aborted current GET, retains pending actions and backs off
from 1 ms to 15 minutes. Only a current exact END resets the owner backoff. Stale epoch/transmit completions cannot affect a replacement connection.

No admitted setter is automatically replayed. Confirmation on a later epoch
cannot acknowledge mutations from an earlier lost epoch. `DestroyReport`
retains those historical unconfirmed counts even when the current connection's
barrier was processed successfully.

`begin_destroy(sync_first, now)` follows the C API's MQ-queue condition. If it cannot defer, it reports Discarded and accounts for pending/unconfirmed
work. Deferred destruction drops queued GET/WATCH requests, drains setters and
any current GET, sends DISCONNECT and waits for the exact confirmation. Its
original deadline is five times the current owner backoff. Late or premature
confirmation, connection loss and timeout cannot produce success. A processing
confirmation does not establish disk durability. `tick` and every host
I/O poll must use that same original deadline.

`begin_confirmed_destroy(now, timeout)` explicitly requests the same official
barrier on the current connection even with an empty transmit queue. It preserves
older-epoch unconfirmed counts and never creates a replacement connection. This
Rust shutdown policy shares the bounded drain state machine; it does not change
the C-compatible queue condition of `begin_destroy`.

The source C API has known discrepancies: WATCH persistence tests the wrong bit;
watch cancellation holes can misroute freshly compacted reconnect WIDs; signed
negation of INT64_MIN is undefined. The Rust owner preserves official
frames and intended logical ownership without copying memory/identity bugs. The per-connection WID correction and premature/late confirmation rejection are
explicitly documented behavioral safety differences, not a private protocol.

## Reference check

The handle oracle compares the original C pending-action logic with the Rust
owner. Use the [reference test guide](../../tests/README.md) for daemon runs.

```sh
python3 crates/gnunet-client/tests/handle_c_oracle.py --source /path/to/pinned/gnunet --output /new/evidence/directory
```
