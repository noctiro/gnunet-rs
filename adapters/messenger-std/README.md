# Caller-driven MESSENGER SERVICE

Service, signing, relay and committed-history owners share one implementation
for Linux, macOS, Windows and FreeBSD. Native connections and the snapshot backend
supply platform I/O; protocol and source-retirement logic stay in this crate.

`gnunet-messenger-service-host` implements the application daemon over the
existing official IPC codec and `Core::Mode::Service`. It requests peer
signatures through the PILS client. The executable supplies operating-system
randomness through `gnunet_types::Entropy`.

## Construction and profiles

`Server::new` borrows the Core and PILS instances and a `CadetStorage` containing
the CADET client instance and its port and channel tables. Callers supply limits,
service access policy, provider endpoints on one shared clock, and entropy.
The executable supplies the resolver. Construction opens no sockets and starts
no tasks. The caller admits connections, drives I/O and requests shutdown.
When no work is runnable, the host waits for I/O, clock changes or the earliest
room, connection or history deadline. A native alarm wakes the service;
the next logical clock sample determines whether a room timer has elapsed.

`Limits.pils_profile` selects the official PILS/HELLO semantics and defaults
to normal `Reference029`; it is separate from the local and remote Messenger
producer-layout profiles. The PILS client verifies nonempty announcements
under only that selected mode. Conditional `ReferenceDeterministic` is explicit,
with no fallback after failed verification. Current signing authority, physical
source epochs and historical provenance remain separate observations.

`Limits.frame_bytes` bounds incoming application requests. The output frame
budget is derived from the Core original-message limit and the IPC wire limit.
CADET applies its own frame limit when forwarding: an original can be accepted
and delivered locally even when it cannot be wrapped for a peer.

## Service operations

Implemented production paths:

* Actual CREATE/DESTROY, OPEN/ENTRY, CLOSE/SYNC, signed SEND and GET IPC. CREATE
  is idempotent and grants no authority or invented ACK. After SERVICE
  admission, a first OPEN/ENTRY is accepted without an additional CREATE
  handshake, as required by the unchanged C client's reconnect path. The first
  structurally decoded request ends only initial-idle classification; per-frame
  and room deadlines, identity validation and original client ownership remain.
  DESTROY physically retires the original MQ. Whole-handle
  public identity, per-room collision assignment and signed KEY/ID
  transitions remain separate. Collision notices propose an ID; the ID
  changes only after its original signed message passes Core.
* Real CADET port announcement, outbound channel creation, incoming channels,
  service credit, CADET_CLI1059 framing, authenticated INFO8 handshake and bounded
  room/peer routing. Remote ENTRY waits for service credit and verified remote
  INFO; a queued CREATE is not a connected-room proof. Ordinary member messages,
  opaque PRIVATE/SECRET/group data and peer controls retain their signed bytes.
* Additional remote ENTRY on an Active room admits the supplied door through the same
  native channel path, or reuses a live matching room/door route. The original
  generated Source identity, room and door must still match and be compatible
  before a notification for that requested door enters the control FIFO.
  Existing Active membership and other tunnels survive a failed additional
  request. One pending entry per lease and one retained complete input per app
  provide bounded backpressure; neither deadline is renewed between polls.
  Complete additional ENTRY input is classified before native expiry, including
  during history freezes, so expiry releases that request instead of closing its
  Active MQ. Partial/invalid input and independent output, sync or initial-entry
  deadlines keep their existing rules. Local `Event::EntryFailed` retains the
  original client/room/door/cause; it is not a new wire failure or a successful
  Entry. The standard observer reports client and cause without room/door bytes.
* Personal rooms with private feeds accept normal local ENTRY (zero or explicit
  self door) and retain the original member assignment, JOIN and notification
  paths without opening a listening port. The private-feed restriction applies
  to OPEN: both an initial OPEN and OPEN after ENTRY are refused, and the actual
  port factory independently enforces that restriction. This does not supply
  missing official AUTHORIZATION MAC data or assert encrypted-group interop.
* A zero ENTRY door resolves to the verified local peer; zero and explicit self
  join through the original service-client assignment without a self channel or
  listening port. This assigns the local client and does not manufacture a JOIN,
  member authentication or remote INFO. The later signed JOIN remains on the
  original client-message path. ENTRY alone leaves the room non-hosting.
* Shared room ownership retains the original logical CADET port across healthy
  PILS/CADET identity changes. Its hash-only PortOpen is a listening intent on
  the same MQ; no PID attestation or service acknowledgement exists on wire.
  Fresh OPEN replies use the applied current identity after the original
  announcement is wholewritten, without re-registering an existing port.
  Whole IPC writing still proves no remote reachability or message delivery.
* Explicit OPEN owns the listening-port request. An already entered room
  retains its membership and peer routes while one bounded pending OPEN waits for
  its original Port to be announced. OPEN during initial entry retains its exact
  input; complete-input expiry is classified before native expiry, including
  history freezes. Original deadlines are not renewed. `Event::OpenFailed`
  preserves local refusal separately from a successful wire response. OPEN,
  CLOSE and SYNC identify the local peer in their room response; ENTRY
  identifies its resolved selected door. The public client permits OPEN after
  ENTRY and repeated OPEN on the same Source, and still waits for the actual
  corresponding written-operation response before completing.
* One shared PILS client signs the 72-byte purpose record for the original
  Messenger digest. The host checks the operation, source epoch and returned
  signer. Core verifies the detached signature and fills the retained frame
  in place before local commit. Admitted, request-written, applied and refusal
  events are distinct; none is a remote publication or delivery receipt.
* Actual peer PEER/CONNECTION/MISS controls, frontier MERGE and local SYNC,
  signature-attributed app notifications, TALK subscription gates, and member
  and epoch bootstrap.
* Signed peer REQUEST follows authenticated deletion links across working and
  selected history.
  If nothing resolves locally, the original request can be forwarded. One
  reply per requesting channel advances as delivery slots become available.
  Framing rechecks the request's live source and history rights.
* Local GET uses the same history lookup. A resolved but
  unreadable original suppresses the missing notice. One reply per app can
  wait for delivery slots and advance one original at a time. The requester
  must still have history rights when a reply is framed. Closing its room
  lease cancels unframed replies, including `LOCAL_REQUEST` fanout.
* A per-room first-write epoch-alias Core dependency preserves known mappings
  for missing predecessor hashes. Missing placeholders remain normal lookup
  targets and do not gate raw notification/forwarding. They grant no membership.
* App and peer bootstrap use a resumable cursor over a bounded prefix of the
  combined working and selected history. Fanout reserves all needed delivery
  slots before queueing any destination. Deliveries queue per connection and share a pool that grows
  on demand to the configured limit. Completion and cancellation free slots
  without changing other deliveries' original deadlines. Each app has one TX
  and a bounded control queue. CADET retains input per channel and uses one
  shared TX; channels without send credit do not block others.
* Local RECEIVE carries the unpadded original and producer-native flags. A
  message that fits local IPC can be used locally even if it cannot fit a CADET
  frame. The peer queue retires an unencodable delivery without disturbing the
  room or other deliveries. A relay may shorten unsigned padding to fit CADET
  while preserving the signed bytes.

## Source retirement

Physical loss never replays an old application packet on a new MQ/channel. Accepting the normal C client's reconnect requests does not by itself restore
logical room intents in the separate Rust high-level client. The intent
recovery implementation is documented in that API and normal command package.
Open logical listening ports can be reannounced by the CADET client.
Batch MQ loss consumes Core observations between source retirements, so the
event queue need not hold every lost tunnel at once. Reconnect metadata is
reserved before removing the original source or tunnel. Whole-write observations
remain recorded independently of a later retirement failure.

The [transport owner](src/server/transport.rs) retains each original Source
until its admitted native output has settled. Revoked or expired unwritten
channel payloads are removed through the SDK's exact queue proof and restore
their send reservation; `OutputLost` reports `exposed: Some(false)`. Other
channels keep their original MQ. An exposed prefix drains only on its original
channel and stream, under the original native deadline checked before each I/O.
Expiry of that prefix or an internal frame physically retires the shared MQ;
its actual loss/exposure report precedes source cleanup. No old output is
retargeted to a replacement channel or counted as a remote acknowledgement.

## Identity recovery

Healthy same-MQ PILS identity changes fence fresh signing while admitted
requests drain with their original identity and deadlines. Core retains each frame.
Physical connection loss cancels unfinished native signing operations before
the retained client can reconnect. Already verified signatures finish under
their original author. Unadmitted drafts and cancelled operations retain their
Core bindings through separately staged failure, room update and retirement;
queue pressure cannot discard them or repeat a completed failure transition.
The fixed signature pool also bounds this cleanup.

Replacement authority requires a signed identity from a strictly newer epoch
of the same native PILS client and a newer identity revision. Socket attachment
alone grants no authority. Repeated losses preserve the first failure and
recovery deadline; protocol, clock and resource failures remain terminal.
`local_peer()` returns no signing authority during rotation or recovery.
Application MQs, committed frames and CADET owners retain their original
cursors and deadlines. Same-PID refreshes do not repeat Core identity changes.

Open rooms track local PEER/MISS commits under fixed parent bounds. PEER(new) precedes MISS for previously announced own identities; public
remote PEER messages cannot extend local signer provenance. Already encoded
application replies and CADET output retain their bytes. Local ENTRY remains a
local-room selection; remote doors retain their selected identity and channel. An old CADET port does not prove that a new PID is reachable; normal CADET
identity recovery requires separate remote-peer qualification. No-clock shutdown retires every app, CADET and PILS physical owner before Core
source cleanup, preserves independent errors and does not claim remote drain.

## Owned history and producer layouts

The history owner provides `history::History::open`, exact
`Server::try_install_history`, one [snapshot worker](../snapshot-std/README.md#selected-objects),
bounded microbatch cuts and durable receipts. See the core
[archive contract](../../crates/gnunet-messenger-core/ARCHIVE.md). `close_all`
first stops app, CADET and PILS connections without sampling the logical clock.
`finish_history` submits the final accepted cut, preserves its outcome, drains
and joins the worker. The socket deadline does not cancel filesystem sync.

New app/peer payload notifications and CADET receive_done wait for the exact
current accepted cut to commit. Existing queued partial writes continue on their
original owners. At most one prepared/worker image exists; mutations of retained
business state pause while that original immutable image is pending. Socket IO,
original cursors, PILS completions and physical retirement still progress.
The selected root pairs a working checkpoint with archive pages. Settled
originals and epochs, completed sessions and their unreferenced contact rows
free working slots only after the worker confirms that root. In-flight
deliveries pin originals until they are framed or canceled. GET, REQUEST and
bootstrap share one verified page cache and recheck their delivery scope after
a pending read. Selected page metadata is indexed by room and ordered by
storage emission within the room. Detachment checks only the room's pages
when choosing a replacement and reserves space before submitting a cut.
Application replay sets `SENT`
only when the recipient's current session signed the original. Replacing a
page for DELETE invalidates its old cached bytes. New page selection requires directory sync;
a fresh store without that barrier keeps originals in its working checkpoint.

The Core's first applied PILS identity enables working and archived history
timers after recovery. A stop during this wait leaves the recovered cut
unchanged. Once applied, the Core peer remains available for the final cut
after the signing connection closes.

`layout::Policy` separates the declared original signed body layout from the
relay's incoming/outgoing padding encoder/decoder layout and room-port
word order. Non-FILE SERVICE bodies have a profile-independent network-order or
opaque grammar; `Portable` records this fact without claiming an original host
endian. FILE width comes from an explicit signer/hash rule or explicitly declared
common NAME_MAX constraint; it is never guessed from message length. Exact
room/message/signer overrides and current relay/room declarations are bounded. Actual cryptographic admission independently checks any expected original signer. The retained body/signature/hash bytes are preserved. Only unsigned outer padding
is repacked for the explicitly configured recipient decoder. Raw C endpoints
have no profile-negotiation message, so deployment policy must supply the facts.



Remote CADET channel destruction revokes new tunnel sends, INFO,
bootstrap and entry-readiness work while retaining already delivered DATA in
its original room/Source. That DATA keeps its original byte cursor and
Receive.until across history preparation/worker commit. It is processed through
the existing verification/semantic path only after the frozen cut permits it,
and local release waits for history_ready. A gone channel receives no
new receive_done/ACK. The original Source retires after that input and any
admitted output settle; other shared
MQ channels and credit events continue to progress. Original admitted native
suffixes, Written/exposure observations and history receipts are not
relabelled as remote acknowledgement or replayed.

Local room closure, refusal and original expiry still revoke held input; later
Destroyed cannot revive it. Expiry checks remain outside the history-freeze
gate and keep their original targets. History failure still fails closed and
permanent shutdown physically closes sources before its independent worker
drain and join.

`history_committed` reports the durable event cut independently of live
PILS identity readiness; explicit volatile mode returns no durable receipt. `history_ready` remains the live-output/identity gate. Revoking physical-source
authority does not undo an earlier worker commit. The normal shutdown report
requires successful final history completion before reporting a committed cut.
