# Colocated TRANSPORT and PEERSTORE runtime

`gnunet-transport-peerstore-runtime` drives the TRANSPORT IPC host and the
[PEERSTORE server](../peerstore-std/README.md) over one fenced journal. Both the
embedded node and `gnunet-transport-node` use this composition. The independent
[TRANSPORT service](../transport-service-std/README.md) uses an external
PEERSTORE over IPC.

## Public interface

`Instances` owns the distinct PILS and PEERSTORE protocol identities borrowed
by either runtime constructor.

`Runtime::new_service` and `startup::foreground_service` use asynchronous PILS
signing without reading local IKM. A current verified1831 announcement activates
the identity. Each accepted purpose35 effect retains its original engine token,
communicator/route, peer, immutable48byte snapshot, exact PILS identity and original
operation ID. Only the independently verified signature completion can
admit a response, which the pure engine verifies again. Local service pressure
leaves the original unclaimed request; result/output pressure retains the actual
verified result. No accepted input or crypto side effect is replayed.

Queue retirement cancels its original logical operation. An already copied
partial request drains on the original framed connection. Its canceled reply
is ignored. Physical PILS loss retires the TRANSPORT clients, creates and queued
outputs before a replacement epoch can activate. Owned native completion and
loss notices retain their original cause and operation through retirement.

The `local-key` feature exposes `new_local` and `foreground_local` for callers
that authorize reading an existing IKM. A verified PILS announcement must
match the derived public key before validation snapshots can be signed locally.
The embedded node uses the standard signing mode.

The process entry is `gnunet-transport-node -c official.conf --state-directory
NEW_RUST_STATE [--local-pils-key]`. This command selects the optional local key
capability at build time. It binds official TRANSPORT and companion
public PEERSTORE IPC, accepts the original inherited TRANSPORT sockets and
parent control stream, and observes shared native termination subscriptions.
Windows materializes transferred sockets before runtime registration and verifies
configured service identity against the current token. Unix foreground startup
does not switch configured USERNAME. Each endpoint applies its own TCP ACL and
`UNIX_MATCH_UID`/`UNIX_MATCH_GID` policy. New local paths are owner-only unless
GID matching applies, which permits group access. Inherited socket permissions
are retained. Windows refuses Unix credential checks while TCP and unchecked
local endpoints follow their configured access policies. The state path is a
new-format Rust journal, never a C sqlite path. It does not launch PILS, CORE or
a communicator.

## Distance-vector routing

The foreground attaches a DV session to its original TRANSPORT server once
the independent PILS connection confirms the active peer. It uses the same
routing and task scheduler as the standalone service. Direct links remain
available during DV startup and rotation when their local identity is unchanged.

DV history defaults to `transport-rust-dv` inside `--state-directory`. Set
`[transport-rust] DV_STORE` to override it with an absolute path after
configuration expansion. The DV ledger and the PEERSTORE journal must have
separate roots. Both direct and routed sender ranges come from the same
fenced PEERSTORE journal.

## Foreground lifecycle and configuration

The asynchronous foreground readiness callback runs for the first verified
identity activation. The original shutdown future stays polled during notification;
stopping cancels that wait and retires the original runtime. Caller-owned status
outboxes retain their original intent and partial submission across cancellation.
An embedding host gives `foreground_service_with_lifecycle` one stop future and
a nonzero drain budget. `PublicationStart::After` allows TRANSPORT to apply
communicator address changes while FEED waits for both the host signal and
three seconds without an effective address-set change. Each change restarts the
monotonic interval. Stopping before the signal leaves the aggregate HELLO with
PILS. `PublicationStart::Immediate` applies the interval without a host barrier
and is the standalone default. Stop takes precedence over initial setup, listener
polls, readiness polls and the publication signal. A synchronous storage call
must return before stop can be observed. `ForegroundExit` reports whether
readiness completed before retirement.

The normal entry selects `[PILS] PROFILE` before creating the state directory or
opening sockets. The default is `reference029` (`reference-0.29.1` is an alias). `deterministic` (`reference-deterministic`) selects the official conditional
address-derived identity. An optional `[transport-rust] PILS_PROFILE` must agree
with the global choice. `lsd0014-text` is an explicit published textual profile,
not an official interoperability qualification. Unknown or conflicting choices
fail without trying another mode.

That one typed choice reaches the PILS client and its optional local-key
matching, managed HELLO admission and verification when reopening the snapshot. Remote
HELLO discovery is separate: `[transport-rust] HELLO_PROFILE` defaults to the
selected identity profile's HELLO policy. Use `reference029` or `deterministic`
to override remote coverage. Foreground callers resolve these choices with
`ConfiguredLimits::read` before startup. Public PEERSTORE values remain
opaque records; storing one does not establish verified discovery or managed
provenance. `Runtime::new_service`/`new_local` callers set `Limits.pils_profile` and
`Limits.discovery_hello_profile`, and supply a Journal opened with the matching
`peerstore::HelloProfiles`. Inconsistent owners fail before clock subscriptions
or a native connection. `Journal::open` and default limits retain029 behavior. No disk format or unresolved transaction is migrated when selecting a profile.

## PEERSTORE journal

`peerstore::Journal` owns the original state directory and its exclusive
writer fence. A transaction syncs the staged file, publishes the original
object, and checks the published identity and bytes. `directory_sync()`
reports the [native directory barrier](../native-std/API.md#anchored-filesystem-operations).
An uncertain publication retains its stage and predecessor and blocks new
writes and timestamp reservations until recovery under the same fence.
FLOW and address certificates obtain disjoint ranges from this highwater.
A journal commit that outlives its FLOW demand never authorizes a send.
Both TRANSPORT hosts share the native maintenance cadence; UTC still
controls record expiry, and a clock correction cannot delay a FLOW tick.

Public records and managed address records share a committed row sequence
and the same snapshot, bounded to 4096 records and 4 MiB. Managed writes
preserve public records; public REPLACE follows the official matching-key
rules. Reopening preserves row order, reserved timestamp ranges and TCP
replay floors. Fencing metadata and temporary names are reserved; valid
data filenames ending in `.new` or `.lock` use the same exclusive fence.

Discovery visits unexpired URL and HELLO records for the requested peer.
The cursor retains the next row sequence and the address ordinal, so
expiry or replacement of earlier records does not shift it. A 0.29 HELLO
signature authenticates metadata only.

## Address publication

Communicator1200/1201 records feed one bounded aggregate owned by original
physical ClientIds. URI sharing survives another owner's delete/EOF, and duplicate
wire address IDs are retained (the normal C add helper transmits0). The shared
HELLO URI parser validates address syntax. Relative lifetime remains an original
refresh hint; the address stays owned until its original delete/physical loss.

The runtime retains the publication ID, physical PILS epoch and original
operation ID for each FEED. Each local full write settles its own revision. A
newer desired set remains dirty. FEED has no application ACK. A later mismatch
requests a fresh snapshot of the current resource set. Loss of the physical
PILS epoch retires the original FEED and reconnects the service owners.

A verified peer change on the same PILS epoch fences new local signing. The
runtime settles already-admitted output and withdraws the old managed records
before activating a replacement. Communicator streams and address leases keep
their original owners.
CORE streams reattach under the replacement identity. An already-admitted
unsigned FEED retains its original FIFO position through the change.

Rust PILS/Unix tests cover one-byte partial old FEED followed by a newer
aggregate, another original communicator surviving withdrawal, original FEED loss
before same-key replacement, no old-body replay and independent provider
HELLO/signature observations. A second legitimate PILS client can produce a late
stale set; the aggregator corrects it with a new operation and the current resource
snapshot. These are native lifecycle tests, not C/network or complete Node credit. The separate `own` module provides original-authority signing admission and
immutable managed-projection interfaces. `SignaturePlan` binds a pure offer to
the observed physical PILS epoch. Admission borrows that offer's original80-byte
region, queues through the native client's Exact identity and claims the
pure certificate in the same synchronous step. Its outcome distinguishes a
queued operation, a refused original plan and an admitted operation that still
needs retirement. Same-key metadata updates on the same MQ can retain the offer;
another physical epoch cannot supply its authority.

## Durable projection

`OwnedProjection` copies verified purpose29 values and the common binary HELLO
message within caller limits. Empty HELLO intent is a managed withdrawal. Its
backend must preserve public/foreign records, reserve managed capacity and retain
the original transaction/fence through uncertain commit outcomes. Each copied member retains its original offer and explicit Staged/Committed
provenance. Qualified committed records may be reused for a changed set or
HELLO-only renewal; only staged members need a new pure commit transition. Selection checks live desired leases, authority/peer, current-record expiry and
pending transaction fences before copying. An unknown replacement cannot fall
back to the preceding value. Pure PILS frame/signature tests exercise these
projection cases; four use explicit lifecycle commit inputs. A separate fifth
case composes Journal transactions: refused preparation retains the exact
projection, pre-I/O abort preserves its signatures, mixed current/staged members
commit, and HELLO-only renewal retains both purpose29 values across reopening.

`own_store::JournalBackend` implements `OwnRecordBackend` with the fenced
Journal. Its `ManagedTransaction` retains the original projection and filesystem
transaction together, including the original OS failure through recovery. It
rechecks current-record expiry at its preparation time; new staged cache
forecasts remain unchanged. The journal performs independent signature and full
private/public quota checks. This component test does not activate the runtime
publisher or establish a new native service, C or default Node profile.

`Runtime::poll_step` fairly drives the native own-address publisher alongside
FEED, validation, service IO and timers. One original signing operation is active
at a time; bounded certificate slots and compact claim indices retain staged and
current members without duplicating offer/value metadata. Purpose29 renews on its
own finite deadline; a HELLO-only refresh reuses still-valid committed addresses. The common binary HELLO receipt also has a finite deadline for FOREVER forecasts.
Purpose29 and the PEERSTORE HELLO run independently of the PILS FEED interval.

Resource and physical-identity changes cancel original logical signing work
before the next native-client poll. Copied frames keep their original MQ and must
drain or physically retire before pure ownership is released. A managed Unknown
retains its exact transaction and quarantines fresh writes. Public PEERSTORE TX
still drains, while new requests remain retained until recovery. Known outcomes
are consumed before later clock errors, and original native causes remain
available through notices and the storage-failure view.

## Cancellation and recovery

Graceful draining waits for managed withdrawal and required original FEED writes. Permanent close retires the PILS owner before settling local own effects;
unresolved storage remains owned and can be explicitly recovered without replay
or old socket ACKs. The foreground composition reports original publication
observations. Rust Unix component tests exercise signing, mixed committed/
staged publication, original-lease withdrawal, partial cancellation and shutdown. Fresh official C interoperability and complete Node acceptance remain separate.

`begin_shutdown` closes the original TRANSPORT and public PEERSTORE clients.
The original publisher withdraws its managed records. A fresh empty FEED then
follows any partial original FEED on the same physical PILS epoch. The closing
owner can observe a derived peer change on that connection. It keeps the
original withdrawal owner. `Progress::Drained` records the committed managed
withdrawal and required local full writes. A PILS announcement is an independent
observation. The runtime returns original write notices before its latched
terminal result. Timeout, clock refusal or physical epoch loss before settlement
fails the drain. `close` can end an unfinished drain immediately.

## Resource admission

Address quotas are a local admission policy. A complete ADD that exceeds the
bounded book returns its original `AddressRejection` through pure receive,
native host step and runtime progress, with a cumulative diagnostic counter. The formal CLI reports the refusal without inventing a wire ACK. The frame is
consumed once; its original MQ, accepted addresses and other owners stay usable. A later original DELETE can free capacity for another ADD.

The book publishes its serialized URI-byte upper bound from its native
plus URI accounting. Setup checks the full 72-byte PILS update wrapper and
104-byte HELLO header against the configured frame limit with checked arithmetic,
before subscribing or connecting. Publication/observation scratch derives from
that bound, while external PILS observations retain the previous 64-address and
4096-byte lower bounds. Raising the local metadata limit above 64 is supported;
incompatible frame policies fail setup rather than dropping a healthy shared
runtime after accepting an address. No accepted URI is truncated or omitted.

`own_aggregate` mirrors the original purpose29 port for purpose7 HELLO signing. It retains the original offer and native epoch, admits through the current
Exact PILS identity, and preserves refused versus admitted-needing-retirement
owners and native causes. Its completion handling borrows the original
operation event, and cancellation checks native operation quiescence before pure
retirement. The publisher uses this helper on native PILS. The focused Rust component
checks do not establish official C interoperability or a complete Node profile.
