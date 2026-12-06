# Native TOPOLOGY runtime

## Interface and ownership

`Runtime::new` takes stable client instances, explicit CORE, PILS, PEERSTORE and
TRANSPORT endpoint sources, finite limits, and a lifetime policy. It snapshots
all selectors together and requires them to share one clock. The runtime opens
sockets when polled and uses the caller's existing Resolver and PEERSTORE. Pure
`Engine` stays outside native protocol details. `poll` and `drive` retain the
original cursors and effects if canceled; `close` retires every original queue
and exposes independent cleanup errors without needing another clock sample.

`embedded::serve` connects to the node's private local endpoints and reports the
verified local identity once CORE, PILS, the initial PEERSTORE monitor and
TRANSPORT are ready. The node owns its stop request and waits for cleanup.

## Protocol sources

TOPOLOGY reuses the native CORE, PILS and PEERSTORE clients and the official
TRANSPORT preference codec from `gnunet-wire`. The TRANSPORT connection
retains immutable cancellation and suggestion frames and the original policy
change until both whole writes complete. The protocol has no acknowledgement.
Partial writes and retirement expose the original byte count and source epoch.
The original suggestions leave when their IPC connection closes. Gossip
subscribes to full HELLO_URI messages through CORE and uses best-effort priority.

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

Native sources rotate at finite intervals (default one hour). Standalone
`DAEMON_LIFETIME` defaults to 365 days; embedded TOPOLOGY follows the node's
lifecycle. Reconnection creates fresh physical epochs and requires a fresh
monitor synchronization. It never renews an old mutation deadline. CORE
cancellation and PEERSTORE drain guards still work if the logical clock stalls.
Temporary retained-record allocation failures wait for the next native tick.

Defaults are 63 peer rows, 1 MiB of cached HELLOs, 64,000 bytes per HELLO,
256 addresses, eight pending HELLOs, one PEERSTORE add operation, one TRANSPORT
control change and 63 CORE sends. Peer, send and input queues grow on admission.
Ingress, add scans and monitor verification share one bounded parser workspace.
See the [policy engine](../../crates/gnunet-topology/README.md) for suppression
storage. CLIENT queues and source bytes have separate budgets.

Native ticks rearm after expiry even when every MQ is idle, so delayed monitor
startup and source guards continue to run. `Error::source` exposes clock,
protocol, connection and I/O errors. The [daemon](../../apps/gnunet-daemon-topology/)
adds the shared STATISTICS producer and diagnostic output.
