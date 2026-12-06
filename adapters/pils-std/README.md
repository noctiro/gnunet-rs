# Native PILS host

The native adapter separates PILS IPC from access to the initial peer key.
The [portable engine](../../crates/gnunet-pils/) owns verification and derivation.

| Feature | Operation |
| --- | --- |
| `client` | Observe announcements and submit SIGN, DH, KEM and FEED over IPC. |
| `identity-read` | Read an existing private key file and return its public identity. |
| `identity-store` | Also initialize a missing key or hold the writer lease. |
| `initial-signer` | Transfer the initial key to a signer, as required by cooperative SECRETSHARING. |
| `derivation` | Transfer a loaded seed into a PILS master key for contextual derivation. |
| `local-key` | Match a caller-supplied master against the client's verified announcement. |
| `service` | Own the durable initial key and serve PILS requests. |

## Service

The `service` feature exposes `startup::foreground_embedded` for an app-owned
PILS service. Supply its configuration, shared clock, readiness callback and
stop future. Configuration supplies an absolute `[PEER] PRIVATE_KEY` and, for
a fresh local endpoint, an absolute `[PILS] UNIXPATH`. An explicit activation
set supplies existing listeners. Fresh local endpoints default to owner access.

`startup::prepare` performs durable private-root preparation.
`startup::foreground_listening_with_async_ready` drives a prepared service on
the caller's listeners. The [normal executable](../../apps/gnunet-service-pils/)
uses this driver with its process startup, stop signals and readiness output.
Callers that own the listener and event loop directly can use
`startup::Prepared::into_host` and drive `service::Host` on their local or TCP
listeners.

Every accepted MQ immediately subscribes to HELLO announcements. SIGN, DHKEM,
legacy DH and FEED retain official request numbers and original-MQ FIFO ordering.
Key replies are encoded into the original stream's send buffer. A FEED that
cannot fit an empty output queue is refused before replacing the announcement.
Canonical input addresses are borrowed; unordered addresses use shared scratch.
The service renews the signed HELLO halfway through its lifetime while clients
are subscribed, or on admission if renewal came due while idle. Renewal preserves
the identity and last address set without copying the addresses to scratch.
The service encodes each update once; subscriber queues retain immutable frames
and independent write cursors. At most one renewal per stream is queued in the
same FIFO with separate credit so it does not take space from key replies or
FEED announcements. A newer publication supersedes a renewal still waiting
to enter the FIFO.

`service::Limits` bounds clients, frame bytes, retained TX frames/bytes, address
scratch/count and syscall slices. Connection and event storage grows on admission.
The service polls ready streams and reserves room to report retirement for every
live stream. Partial frames survive canceled drives.
Shutdown closes physical streams, erases pure service secrets, then releases the
writer lease. Write progress describes local transfer, not remote processing.

## Private root

`identity::load_or_create` reads or creates the exact official raw32 seed at
`[PEER] PRIVATE_KEY`. `[PILS] SECRET_KEY_FILE` is not the active source setting.
`load_existing` performs no creation or writer-lock acquisition.
Use `read_public_key` for observation and `load_or_initialize_public_key` when
the caller may initialize a missing key. Both return only the public identity.
Key owners use `load_existing` or `load_or_create` when they need the seed or lease.

The namespace owner retains an original directory, persistent lock and complete
native file identities. Startup adoption rechecks the held key and its relative
name against the final readback's identity, extent, modification time and change
time. Files must be private regular single-link objects;
symlinks, malformed keys and changed names fail. Unix namespaces require the
effective owner without group/other writes. Windows checks trusted ownership and
native DACLs; key files require the process user and private data access.
Namespace administration and hostile replacement remain caller exclusions.

Creation synchronizes and closes the private staging writer before publishing
without replacing an existing key. Readback and the retained lease use the same
original file through a separate read-only handle. Existing keys retain their
original read-only handle through synchronization and reread. Windows uses a
separate identity-bound sync handle and consumes its close before reread; Unix
syncs the original read handle. Only initial absence permits generation. Publication
errors retain the original native cause, attempted-publication, writer-close and
staging-cleanup observations; interrupted writes are not retried. A failure
returns no usable key/lease even when publication effects are uncertain.
`KeyLease::directory_sync` reports the actual directory barrier separately from
file synchronization. [Native directory barrier](../native-std/API.md#anchored-filesystem-operations)

## Profiles

`[PILS] PROFILE=reference029` (also `reference-0.29.1`, the default) selects the
official ordinary build: an empty address hash preserves PID across FEEDs and
HELLO signatures cover metadata. `deterministic` selects the official conditional
address-derived identity and metadata/address signature coverage. All consumers
must choose the same profile; invalid selections fail before private creation.

## Client

The optional `client` feature adds `client::Client`, a movable, explicitly polled
Rust PILS client. The caller supplies exclusively borrowed `Instance` storage,
`EndpointSource` and the intended shared CLIENT/Resolver/clock context. Offline
crypto requests own their bytes and IDs; the runtime pending limit and the
metadata slot count bound capacity. Each request is encoded into an exact-length
heap buffer. FEED writes its HELLO block directly into that buffer. Announcement
verification borrows canonical addresses from the input frame. It allocates
normalization space only for unordered addresses and releases it when the MQ
retires.

The client passes a reference to the original immutable request buffer to
`Framed<Origin>` without copying the payload. The writer charges the buffer
capacity against its queue budget and keeps its own cursor, so partial output
drains after logical cancellation. A full write completes the original transmit
lease. Partial input, output, connection attempts and retry timers survive a
dropped `drive` future. A `drive` deadline limits that wait only. Fatal framing,
protocol and I/O errors close the stream and release its input and output state
before invalidating the old MQ identity and registering a retry. A clock-port
refusal preserves its actual cause and never fabricates a successful write,
socket failure or operation completion. A complete secret frame can remain
retained until a dispatch-time clock refusal is recovered; closing or dropping
the owner erases that frame.

Initial CLIENT native connection failures retry within the same logical MQ
(first delay1ms, exponential cap15min). Established MQ loss reports retained
crypto operations and unsubmitted/submission-unknown FEED operations, then uses
the pure PILS retry policy. A refused CLIENT time/Resolver port requires explicit
`recover_ports`; it keeps the original admitted IDs and canonical clock context. `reconnect` returns its owned loss report immediately. Caller-requested shutdown
returns pending original IDs. There is no background callback whose completion
can be silently lost when a later close occurs.

FEED has no remote acknowledgement. Its full local write retires only the local
operation; this client retains no desired address set and does not automatically
replay it. Applications that need current addresses after reconnect must retain
their desired state and explicitly re-feed it. Sign/DH/KEM replay their original
request bytes and wire RID after MQ loss, so a canceled operation cannot be
mistaken for a newly admitted one. RID exhaustion is explicit; closing the old
physical MQ and reporting pending work precedes construction of another owner.

A live `Client::announcement()` borrows the exact PILS frame and HELLO block with
their verified identity and signature profile. Its coverage is the same as the
selected profile; the original MQ must still be current. DH/KEM replies contain
no peer field, so `Exact` binds to that MQ's verified message order. Signatures
verify against their returned signer. A changed key fails the `Exact` operation
and erases the received secret. Local key access requires a matching master key.
Profiles are explicit, with no fallback between Reference029 and LSD0014 text
semantics.

## Example

```sh
cargo run -p gnunet-pils-host --features local-key --example pils-client -- SOCKET IKM
```

The optional `recovery` argument enables explicit stdin checkpoints for the finite
acceptance caller. Normal service configuration uses `gnunet-service-pils -c FILE`.
See the central [compatibility contract](../../spec/gnunet/compatibility.md) for
interoperability requirements and qualification scope.
