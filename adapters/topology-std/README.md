# Native TOPOLOGY runtime

## Interface and ownership

`Runtime::new` takes external stable CORE/PILS/general-PEERSTORE/monitor-PEERSTORE instances, explicit CORE/PILS/PEERSTORE/TRANSPORT `EndpointSource`s, and finite limits. It snapshots all selectors together (one revision per shared LiveConfiguration) and requires the same RuntimeClock. It creates no socket until polled, no hidden Resolver/task/thread, and no private file/key/store owner. Pure `Engine` stays outside native protocol details. `poll`/`drive` cancellation preserves original cursors and effects; `close` stops every MQ independently of clock, preserves cleanup failure separately, consumes original close completions, and drops no source into an implicit replacement.

## Protocol sources

Existing native CORE, PILS and PEERSTORE clients are reused. The small private TRANSPORT owner reuses the existing official `application::Preference` encoder for exact44-byte1300/1301 frames over shared CLIENT/Framed. It retains immutable cancellation/new-suggestion frames and the original pure effect until both whole writes complete. No ACK exists. Partial failure/close reports original byte exposure and source epoch; original hints disappear only after the original MQ physically closes. Fresh policy can create a new effect on an actually new source. No private service-info field is added to CORE INIT; pinned CORE's prefix is8 bytes plus BE16 message types. Gossip subscribes to full type16 HELLO_URI and uses best-effort priority1.

PILS supplies the local identity and its signature coverage. An identity change
retires the old CORE source; mismatched identities cannot retag peer connections.
CORE self notifications do not occupy remote rows. The PEERSTORE queue keeps
each verified HELLO in its original CORE allocation, with its ingress epoch,
sender and deadline. The deadline is capped by the authenticated expiration and
rechecked before starting the scan. Capacity refusal does not imply a remote
acknowledgement or store result. Once the PEERSTORE client owns the serialized
STORE request, the add job retains its receipt and releases the original frame.

PEERSTORE monitoring uses a dedicated MQ, exact subsystem `peerstore` and key `peerstore-peer-hello-uri`, initial iteration and credit/SYNC. Cache removal removes local HELLO bytes. Every retained HELLO is signature checked, with metadata-only address limitations preserved. Monitor source loss clears current synchronization; a fresh original monitor epoch must reach SYNC. It does not assert uninterrupted notification continuity.

Incoming gossip invokes the public hello_add algorithm through the general native PEERSTORE owner: iterate that exact peer/key; keep a valid newer-expiration record; otherwise wait for iteration END before submitting an exact REPLACE STORE with the original full message and HELLO expiration. Each scan/STORE/NEXT/STOP is an original operation/epoch. Only STORE_RESULT produces `HelloAddStatus::Store(raw)` (GNUNET_OK is1); queue/write/scan end and skipping an existing newer record are separate outcomes. Loss of an exposed STORE is unknown and never replayed. Cancellation/finite bounds retain the original partial suffix/STOP only through the first cancellation anchored at min(native hard, current native time)+grace, then physically retire the original MQ. No store files are opened by this adapter.

## Deadlines and resource bounds

All native sources have explicit periodic finite rotation and the daemon intent has one original finite lifetime (defaults: sources1h, daemon365days). Reconnection creates fresh physical epochs and explicit fresh monitor synchronization/current-policy intents; it never renews an old mutation deadline. Native guards and timers run before coherent clock waits, including revision races. Clock failure closes every original source before returning. Core cancellation and PEERSTORE drain guards are independent of clock progress. Native error/capacity causes remain typed. Temporary retained-record allocation failures back off to the runtime's finite tick rather than spinning on Capacity/WouldBlock.

Defaults are 63 peer rows, 1 MiB of cached HELLOs, 64,000 bytes per HELLO,
256 addresses, eight pending HELLOs, one PEERSTORE add operation, one TRANSPORT
control change and 63 CORE sends. Peer, send and input queues grow on admission.
Ingress, add scans and monitor verification share one bounded parser workspace.
See the [policy engine](../../crates/gnunet-topology/README.md) for suppression
storage. CLIENT queues and source bytes have separate budgets.

Native ticks rearm after expiry even when every MQ is idle, so delayed monitor startup and source guards continue to run. Nested clock, protocol, connection and I/O errors remain available through `Error::source`. The [daemon](../../apps/gnunet-daemon-topology/) composes the shared STATISTICS producer and selected diagnostics around this runtime. See [open work](../../IMPLEMENTATION_STATUS.md) for remaining qualification.
