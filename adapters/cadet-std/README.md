# Native CADET clients and services

This adapter hosts the [CADET protocol](../../crates/gnunet-cadet/) on native
streams. Select the owner your application drives:

| Feature | Owner and dependencies |
| --- | --- |
| Default | Application `Client` and management `Inspector` over the caller's CLIENT endpoint. |
| `service` | Application IPC `Server`, access checks and management replies. Remote channel work goes to a caller-supplied peer coordinator. |
| `peer-engine` | `service` plus a peer coordinator backed by CORE connections, authenticated tunnels and PILS identity operations. |
| `startup` | Embeds the peer engine, owns startup and retirement, and uses the configured DHT and TRANSPORT endpoints for discovery and connection requests. |
| `program` | Runs that service as a standalone process with Resolver, parent control and diagnostics. |

## Application client

`Client::new` borrows a pure Instance and fixed port/channel metadata, plus an
explicit EndpointSource and native Limits. Poll `Client::poll` or `drive` from
the caller's runtime. No background task, hidden Resolver, private handshake or
unbounded payload queue is created. `clock()` returns the original shared source
clock for containing owners.

`listen`, `open`, `send`, `destroy` and `receive_done` retain one original
immutable outgoing frame. Use `send_with` to encode directly into the final
message buffer before any send credit is spent. Use `send_owned` to transfer an
already encoded frame. A compact frame with exact CADET envelope headroom is
wrapped in place; refusal returns the frame and preserves send credit.
`Step::Written` confirms a full local write. `Step::Credit` grants a local send
slot. `Step::Data` owns the received IPC bytes and their processing token.
Canceling a wait preserves the
cursors. On physical loss, `Step::Lost` retains the cause and whether the pending
frame was exposed. Reconnect reannounces logical listening ports; channels and
payloads require new application work.

`discard_unexposed` removes an exact pending frame only when the native queue
proves no byte was written, then rolls back its logical reservation and send
credit. An exposed frame stays pending and returns `false`; it must finish on
the original stream or settle through physical source loss. This sends no wire
cancellation and creates no remote receipt.

`inspect::Inspector` gives each peer/tunnel/path query its own MQ. It emits
original frames incrementally and completes only on the matching official END. EOF is interrupted; partial results remain in Report. The current official C
service has no GetChannel handler, so no working operation is fabricated for it. `gnunet-cli cadet --help` documents the streaming command entry points.

`cadet_block_loopback` is a test/example driver for two Rust clients through an
unchanged official v0.29.1 CADET daemon's own-peer path. It exchanges official FS
140/141 frames, authenticates a DBLOCK and checks management END records.

## Application server

The `startup` feature exposes `startup::serve_embedded` for a node that owns
its private IPC endpoints and persistent monotime path. It uses the daemon's
same CADET coordinator and enables client admission after the original PILS
identity matches CORE's reply. Provide a local DHT endpoint to publish the
local peer's HELLO and discover paths. All embedded dependencies use the supplied
local paths. Complete the stop future and drive the service to return before
retiring its dependencies or releasing the IPC directory.

The standalone daemon selects `program` for native signals, parent readiness,
configured endpoint resolution and diagnostics. It supplies its STATISTICS
publisher to `startup::program::serve`; the coordinator drives publication and
retires it on the invocation's original Resolver and clock.

`server::Server` drives the independent application SERVICE core over actual
accepted streams. The caller supplies configured listeners, admission policy,
bounded tables/shared payload buffers and the canonical clock. Native peer
metadata grows with admitted MQs. Each MQ retains its input, immutable output
and partial cursors across canceled waits. Positive output and complete writes
update the pure owner before observation;
physical retirement precedes detach. Local loopback uses port ownership,
send credit and application receive_done.

Owned peer receive slots reserve space for the LOCAL_DATA header. After queue
preflight the service writes the header in place and moves the allocation into
the native send queue. The writer charges its retained capacity and compacts
only if needed to fit. Fixed receive slots encode into separate output storage.

An explicit Destroy with accepted outgoing work reserves its drain row before
the channel stops accepting new data. The server polls only active drains and
releases the table when the last drain settles. The original finite bound
survives retries and duplicate Destroy requests. If that
source MQ subsequently reaches EOF or a socket error, ingress and ports revoke,
other channel work cancels, and the native row stops I/O. Already admitted outgoing DATA drains on its existing destination owner.
The first loss cause and immutable pending output remain retained. The source
then physically retires before pure detach; clock failure and immediate shutdown
still close it directly. EOF never creates a replacement source or send receipt.

The caller owns that Server and its application pools. `node::Parts` borrows it
for one peer coordinator lifetime, so peer construction failure cannot consume
the long-lived application owner. Explicit normal cleanup remains in the caller;
Node's Drop still closes application MQs when its peer debt was not explicitly
retired. Explicit `retire_peers` pauses application IO while independent peer
sources and original effects drain; `release_applications` requires the actual
Node barrier, and the caller also retires its independent signer. A released Node
cannot poll again and its Drop preserves the application's original MQs. The pure identity-cut barrier preserves logical port handles and established
loopback pairs, rejects remaining dispatched opens/bindings before mutation and
recomputes current port challenges without changing frozen native output.

Peer operations remain explicit `next_open`/`next_send`/receive/close effects,
bound to peer owners and their completions. An authenticated peer Destroy
revokes further sends for that channel in the same coordinator turn. Already
started CORE sends retain their original completion ownership. Without a peer
backend there is no remote Ready or credit. Management serving still requires real
coordinator state; known unsupported requests return a protocol failure rather
than a fabricated END. Capacity-blocked input stays retained in wire order;
the caller must apply a bounded retirement policy when later requests on that
same MQ would be required to free its resources. `Stopped` describes local MQs,
not external peer-effect quiescence.

## CORE connection bridge

`connection::Bridge` owns the native CORE client and borrows fixed peer and send
storage. Lookups use the original CORE slot and validate the full peer or send
handle. Each peer can hold one native send at a time. On peer disconnect, the
outstanding send keeps the original peer and Book neighbor while its CORE slot
can be reused. A replacement with the same identity receives a new Book
neighbor after the original retires.
Large route frames stored on the heap share their original allocation with
CORE. A relay can reuse the receive allocation for the next hop if it fits the
chosen slot, including the hidden CORE notification prefix. Small frames and
fixed caller buffers are copied. The routing and CORE byte limits still apply
independently.
Only actual write receipts record byte exposure. Input effects use synchronous
callbacks; capacity refusal reports loss of the original packet. The Book binds
the decoded endpoint packet to its original CORE source, and the tunnel uses
that receipt for authentication. Discovery, signing, KX/channel orchestration
and connection timers remain the coordinator's work.

`Bridge::report` and `Node::connection_report` retain bounded cumulative counts
of exposed sends returned without a whole-write fact, including the subset
whose original frames contained tunnel ciphertext. Counts advance only when
the original native source returns. They describe local partial retirement,
not remote receipt or application delivery, and retain no payload history.

The bridge observes shared CORE send slots, retained bytes and request output
room separately from each neighbor's active send and request frontier. When
either opens, it schedules the owner once so the Node can prepare ACK or DATA
even when the Book has no queued frame. Availability permits an admission
attempt; the exact source still has to fit and await its own wire SendReady.

The next native send deadline is indexed by its retained send slot. Closing a
bounded opening route hands the bridge the exact active CREATE to cancel, even
before its deadline. The hard retirement bound stays fixed while exposed bytes
drain.

## Identity and keys

`identity_dh::Connecting` observes and verifies its PILS identity before
binding one shared `identity_dh::Port`. Fixed job and context tables bound
concurrent DH operations and reject copied old requests after slot reuse. Private
results remain tied to their original operation, identity, epoch and deadline;
canceling a wait does not retire copied request bytes. The standard C PILS
component example checks both initial KX roles and Rust AEAD without reading a
private key. Its Book/CORE link is explicitly modeled, so it does not prove C
encrypted peer interoperability. Dynamic controllers own non-Copy context
leases from caller-supplied fixed registries. Scopes borrow stable domains and
registry rows, so controllers can move and retired rows can serve new peers
while old tokens remain stale. The shared native DH source similarly owns an
explicit binding lease. Logical revocation prevents new admissions; original
native jobs retain their separate drain obligation. Registry availability
does not assert physical quiescence. The node coordinator supports
directly connected CORE peers and explicitly admitted verified DHT routing
candidates. The ordinary foreground supplies the DHT discovery owner;
explicit `[cadet-rust] PEER_CORE=NO` selects its local-only profile.

## Management

`management` supplies bounded PEERS/TUNNELS/PATH snapshots. Node captures actual
Book/controller/channel state for the selected request and binds the completed
snapshot to the original MQ/query. Tunnel lists use no path storage. Path queries
retain only matching indirect paths and emit them by increasing offset. The
explicit local-only service captures an empty peer domain.
The snapshot budget includes reserved buffer capacity. The send queue copies a
snapshot frame into its final storage; backpressure leaves the snapshot cursor
in place. Partial writes retain the original query and frame. Only a complete
matching END write finishes the query. Another management MQ or ordinary
application can continue while one inspector is slow. A server without a
provider returns Unsupported for management. The pinned C service has no
GetChannel handler. These metadata snapshots do not attest peer processing or
authentication.

## Peer coordinator and signing

`node::Node` owns the application, connection and DH drivers, with fixed peer
and channel slot counts. The foreground grows the
[skipped-key buffers](../../crates/gnunet-cadet/TUNNEL.md#ownership-and-integration-api)
on receive gaps, and seals channel output into its final connection book slot.
`poll_signing` drives one separate
node-wide `signing::Signer`, preserving original purpose38 jobs and native
retirement. `monotime::Store::reserve` commits a range before Node consumes values
with `take_next`; no disk sync runs inside socket polling. Original CORE sends
have independent finite lifetimes and hard retirement bounds. Logical revocation
does not settle physical IO, and full CORE writes do not acknowledge peer data.

The shared `Timebase` separates native elapsed observations from logical time.
Active work still checks the configured logical source. After physical CORE
closure, the bridge returns original send sources and peer losses using only
the same native epoch, even when logical time remains unavailable. Closing Node
generations use that epoch to retire existing peer and signing effects. The
original clock failure remains a failure; cleanup supplies no absolute time,
replacement connection, replay or new authentication authority.

The monotime store shares reservation policy across native targets. Its file
owner uses original private directories, a physical exclusive lock and pinned
selected/pending images. Replacement failures block further reservations until
exact reconciliation; all values in a reconciled failed range remain burned.
Windows flushes the selected file after replacement before reading back its
80-byte checked state, including the file metadata described by the
[Windows caching contract](https://learn.microsoft.com/en-us/windows/win32/fileio/file-caching).
`Store::directory_sync` and `Range::directory_sync` expose the separate
[native naming barrier](../native-std/API.md#anchored-filesystem-operations).
An outstanding range retains the original writer lock after its store drops.

A new sign admission selects the current verified PILS
announcement only after matching the original MQ epoch and original peer-key
anchor. This accepts a refreshed same-key HELLO revision without changing that
anchor, a previously admitted job, its purpose, expiry or fixed hard-stop target. Exact PILS admission and existing signature verification remain mandatory;
changed-key or changed-epoch sources keep their original refusal/close behavior.

## Discovery

CADET publishes the current signed PILS HELLO through the configured DHT.
`[cadet] ID_ANNOUNCE_TIME` controls the refresh interval (default one hour);
changes to the HELLO schedule a new publication. PUT and GET request recorded
routes with `[cadet] DHT_REPLICATION_LEVEL` (default three) and use SHA-512 of
the peer identity, the key required by the DHT HELLO block plugin. See the
[C CADET discovery limitation](../../IMPLEMENTATION_STATUS.md#known-limits).
Only one publication can be outstanding. Replacement, expiry and shutdown
cancel unissued work or retire the stream carrying an unfinished stale PUT.

Node issues a discovery ticket for a pending application open or for an
authenticated tunnel with an established channel that loses its last endpoint
path. Temporary CORE send backpressure does not invalidate an existing path.
The service holds one DHT GET per destination through its original STOP.
Each GET can retain three verified paths with distinct first hops while CREATE
is pending. If the opening fails, the same GET resumes candidate selection,
trying unused paths first. A confirmed path, canceled demand, or the original
lookup deadline ends the GET.

The service verifies DHT HELLO and path signatures before admission. While one
GET is live, a UTC rollback cannot renew a signed proof, even after its slot is
replaced or DHT reconnects. An admitted CREATE and its retries use a fixed
elapsed deadline capped by the earlier DHT and HELLO expiry, one share of the
lookup budget, and the original ticket. Node checks that ticket, the path
endpoints and uniqueness, and the current first-hop neighbor.
CORE cancels an unwritten CREATE on expiry and drains any original exposed
suffix. A replacement path uses the existing CADET handshake, and a confirmed
tunnel retains its keys and established channels during lookup.

## Diagnostics

The standard `CADET_DROP_CADET_MESSAGE` diagnostic request is accepted on the
ordinary application MQ for its original channel. The pure/native client API
retains its original immutable transmit token and has no service ACK or replay
across source loss. One bounded opaque two-byte selector replaces the previous
selector; zero clears it, unknown channels are ignored, and the next matching
peer plaintext is discarded before encryption or CORE queueing. The fixed
C daemon compares these bytes directly against the encoded peer header; they are
preserved without a host/network-order reinterpretation. Local loopback traffic
and unrelated channels/packet types do not consume it.

An explicit `Emission::Dropped` is separate from `Sent` and physical failure;
exposed attempts cannot be relabeled dropped. Reliable DATA/OPEN retain their
original MID/payload and bounded retry; dropped ACK/OPEN_ACK/DESTROY consume only
the selected original control attempt. Node reports diagnostic drops
separately from physical writes and peer acceptance.

The Node retains fixed first/last authenticated DATA and DATA_ACK observations for
the last original channel occupying each preallocated slot. Records identify
its peer, tunnel allocation, wire channel and application port hash. DATA
records include MID, original expected base and the stripped owner result;
ACK records include its base/bitmap, acceptance count and free send slots
before/after application. Counts have an explicit overflow flag. No payload,
private key or authority token is stored, and observing a record changes no
protocol decision, timer, retry, queue, nonce or acknowledgement.

Records remain after the original owner returns its slab; a later channel
allocation replaces that slot's previous diagnostic occupant. This is bounded
last-occupant evidence, not a complete lifecycle or packet history. The normal
service emits those retained records once at final INFO reporting, without
logging every input or allocating a traffic-sized history.

## Channel lifecycle

CTNs are indexed by their original tunnel allocation. A closing owner
still reserves its number while any original native attempt, send result,
receive handoff or application binding remains. It releases the CTN when the
closed owner returns its buffer package. An unknown-channel negative response
holds its CTN from successful queueing until the last response has a terminal
local outcome. Rejections use the pending frame budget.
A later authenticated OPEN on an absent CTN can create a new channel, including
when a peer service restarts while the original encrypted tunnel survives. This
matches the official active-channel map rather than banning a CTN until tunnel
keys retire. Existing tunnel authentication, ciphertext replay checks, CTN side
selection, port proof and original ChannelOwner/Application generations remain.

An authenticated OPEN to a currently closed port retains the official
LOOSE lifecycle in a bounded table of active waits sharing the incoming CTN
budget. It keeps the original tunnel allocation, CTN and h_port, with canonical/native
bounds fixed 30 seconds after admission. Duplicate OPEN neither replaces those
bytes nor renews that target. No payload/channel slab or application endpoint
is allocated while the port is closed; DATA/ACK without a listener is ignored
without a delivery or flow ACK. An authenticated remote DESTROY removes only
that original pending entry.

Normal polling rechecks local port registrations. A matching current
listener permits the ordinary challenge-verified ChannelOwner allocation and
application accept, then the existing output path emits standard OPEN_ACK. Temporary capacity keeps the same original pending entry and deadline. The
private service port record caches its fixed-local-peer challenge at actual
registration, avoiding repeated SHA512 work while scanning waiting entries.

The first closed-port timeout removes local state and its now-idle CTN claim;
it sends no DESTROY, matching the official timeout callback. A retry
after that removal can start a fresh request; it cannot prolong an existing
pending wait. Both the canonical deadline and original native Instant wake the
same Node; expiry is checked again immediately before application accept. Pending entries keep their tunnel out of idle retirement and appear in actual
management channel counts. Stop/tunnel close or stale Scope retires them without
minting a new source, key, retry or deadline.

The final INFO summary counts retained, bound, expired and remotely destroyed
waits separately.

## Send scheduling

Peer maintenance visits occupied channel rows in round-robin order. A row
remains occupied until its owner returns the buffers. Channel output selects a
route when a packet is due or a new confirmed tunnel epoch needs an outbound
OPEN. A retry blocked on the path leaves original opening deadlines armed.

The Node wakes at the earliest route alarm, eligible keepalive, idle tunnel
deadline, or discovery deadline or backoff. CORE readiness and frame release
drive work that is waiting for those resources.

The Node selects pending application sends through the pure service's
`next_send_where` boundary. Its readonly predicate locates the native row by
the original application channel and checks its binding, retirement, a free
retained-admission slot and the original peer owner's available send window.
A blocked channel leaves other queued
channel heads eligible. `admit_send` checks the original binding and queue head,
then moves compatible owned payloads to the reliable channel. If all candidates
are blocked, the application class waits for peer ACKs or owner progress.
