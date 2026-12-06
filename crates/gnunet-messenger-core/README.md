# Messenger state core

`gnunet-messenger-core` implements bounded, caller-driven protocol state above
the official message codec and Rust cryptography. The wire baseline is GNUnet
v0.29.1 commit `346358e26d4dcc2dc4f51bef5d52dca29c7d8165`; the shared
[compatibility policy](../../spec/gnunet/compatibility.md) defines reference scope.

With default features, `Core::with_service_buffers` hosts rooms without an
allocator. `alloc` adds heap-backed service storage and client state, including
private-message decryption and group keys. Neither mode performs file or socket
I/O or acquires entropy. The core hashes message and history indexes with
`gnunet-hash`; `gnunet-messenger` owns signature verification and encryption.
Retained payloads and drafts have exclusive, zeroizing storage.

The caller lends an exclusive `Instance` to Core. Public handles and provider
bindings carry that instance's identity and their slot generations. The core
checks both when accepting a handle; queued events keep their original
generations after slot reuse.

Owned `HandleObservation`, `BindingObservation` and `EventObservation` snapshots
preserve terminal diagnostics without retaining live authority. Their local
coordinates are not unique across instances and cannot reconstruct a handle or
select an operation. Runtime owners continue to use the borrowed tokens.

## Causal state and room shutdown

The selected outgoing predecessor and its epoch come from the same accepted
vertex. Concurrent frontier branches remain available for MERGE; selecting a
predecessor from one branch with another branch's key snapshot is invalid.
An authenticated vertex updates the graph before semantic processing and can
complete its causal links while waiting for an epoch or key. Client frontier
updates require an actual RECENT notification; history and GET correlation do
not supply that observation. Membership, MAC verification and plaintext
acceptance retain their separate checks.

Client SYNC retains its original operation until bounded graph work validates
the returned predecessor, its epoch and the captured frontier obligations.
The native reply alone is not an authenticated frontier. Generation-aware
scratch records visited nodes; later unrelated heads retain their own paired
cursor. Historical key controls use the official epoch-node anchor, and ordinary
drafts wait for a proven coherent frontier rather than selecting an old branch.

`lease.rs` owns client lease retirement and reopening. `retire_room_lease`
requires the original whole-written CLOSE and its matching notification.
An optional paired LEAVE must belong to that same source, retain its original
signed kind and have an actual whole-write receipt. Retirement consumes these
jobs without emitting a completion event for an unechoed LEAVE. Unrelated
pending operations remain a refusal; other sources keep their ownership.

## State and ownership

`ByteSlot` lends one exclusive working buffer from caller memory.
`OriginalPool` retains multiple immutable originals under independent record
and byte limits. Access requires a handle from that pool and generation.
Removal and pool drop erase the bytes, and compaction preserves live handles.

`Core::with_service_buffers` borrows service history, work and room state.
The `ROOMS` parameter of `ServiceBuffers` must match `Limits::rooms`;
the resulting Core owns its room slots and partition directory in place. Pass
the history pool, frame workspace, `ServiceRoomStorage`, work pool,
`ServiceTables` and the KEY ancestry workspace to `ServiceBuffers::new`.
The ancestry workspace uses one `HistoryCell` per configured message slot in
a single room and is reused across rooms. Initialize new cells with
`HistoryCell::EMPTY`. The history and work pools start empty and
use disjoint byte and slot slices. The work pool needs at least one slot and
`Limits::frame_bytes` bytes; the history workspace needs at least that many
bytes. A full history pool leaves the work pool's slots available.

Build `ServiceRoomStorage::new` from these disjoint buffers, partitioned by room
slot index:

- `RoomHistoryStorage` holds the message table, hash index, work queue and
  maintenance cells. Use `HistoryMaintenanceCell::cells_per_room` to size the
  maintenance buffer for each room.
  Each slice has `Limits::rooms * Limits::messages_per_room` cells.
- `RoomTableStorage` holds sources, sessions, epochs, subscriptions, operations
  and missing-message rows. Each slice has `Limits::rooms` times its associated
  per-room limit.
- `RoomQueueStorage` holds the frontier and completion stack (message limit),
  peer list (source limit), and completion FIFO (session limit). Each slice
  has `Limits::rooms` times the indicated per-room limit.
- Size the `EpochAliasCell` slice with `ServiceRoomStorage::epoch_alias_cells`.
- Divide the `EpochMemberCell` slice evenly among rooms, with at least
  `Limits::sessions_per_room` cells per room. Each partition holds immutable
  snapshots. Completion uses one cell per contact retained in each snapshot
  and refuses an update if it cannot fit in full.

Initialize typed cells with `empty()`. A room's partition is charged to
`Limits::total_bytes` while that room is admitted and becomes reusable on
retirement. `receive_borrowed` admits the original into the history pool.
Queries and archive preparation borrow that original; processing uses the frame
workspace so other records can change during the same turn.

Give `ServiceTables::new` contact, event and historical signer slices sized to
`Limits::contacts`, `Limits::events` and `Limits::own_signers`, and an empty,
independent name pool. Initialize contacts and events with `empty()`. The name
pool needs one slot per contact and at least `Limits::name_bytes` bytes. A
failed replacement preserves the previous name; retiring a contact returns its
slot and bytes. Core charges the three metadata tables to `Limits::total_bytes`
at construction and adds name bytes only as it retains them.

With `alloc`, `Core::new` can adopt owned input without copying.
`Limits::messages_per_room` bounds the range of history slots. Owned
message records, the hash index, the ready queue and the frontier grow together
as frames arrive, under `Limits::total_bytes`. Already admitted records can be
requeued or become frontier tips without allocating. Existing slot indices and
generations survive growth. Caller-owned history keeps its configured partition
size. Owned sources, sessions, epochs, subscriptions, operations and
missing-message tables start empty. Each grows on admission within its own
entry limit and the core's byte budget. Growth and archive recovery preserve
the slot index and generation of retained entries. Vacated cells can be reused;
retiring the room releases its backing storage. Caller-owned table and epoch
member cells keep their fixed partitions and are charged at room creation.
The owned contact table is shared across rooms and starts empty. A JOIN that
creates a contact stages its slot, member session and epoch under the same byte
budget. Unreferenced contacts release their names and leave generational slots
available for reuse. Caller-owned contact cells are charged at core creation.
Client recipient keys also start empty and grow within `sessions_per_room`
and the byte budget. `stage_recipient_key` validates the current local member
before reserving storage. Refusal returns the input key; an accepted admission
can return it with `into_key` before commit. Growth preserves earlier keys for
historical decryption and erases the superseded backing.
Client history keeps a byte-charged bitmap of pending and scheduled ciphertext.
`advance_decryption` uses caller-provided scratch for one scheduled attempt.
An attempt without a matching key stays pending until relevant key or epoch
state changes. A capacity refusal leaves the attempt scheduled for retry.
Service history allocates no decryption bitmap.
An owned session completion walk reserves its marks on first use under the
same byte limit, using only backed resident slots and detached rows.
The owned SERVICE epoch hint index grows as authenticated messages add
distinct hints; it preserves the first value for each exact hash.
`Core::with_frame_pool` borrows the signed frame pool and its workspace, while
`Core::with_fixed_history` takes `FixedHistoryBuffers`, which also includes the
per-room message table, index and ready queue. Both use bounded allocations for
the remaining room state. See
[archive recovery](ARCHIVE.md#retained-facts-and-recovery) for the matching
constructors.

Group keys, confirmations and authenticated nonce history belong to clients.
Clients reserve group and nonce space at epoch admission so late key completion
can process pending confirmations. Hosted rooms retain authenticated originals
without interpreting their key controls.

`Core` retains bounded, generational rooms, original sources, member
sessions, contacts, message/tombstone slots, epochs, groups, subscriptions,
original provider/native jobs and logical missing rows. It accounts actual
retained capacities (including in-flight transferred original work), fixed
metadata, names, plaintext and nested epoch/group tables. Table lower bounds are
checked before bulk allocation; capacities are charged before insertion. Limits bound each table, nonce history, event queue, frame size and processing
phase. Capacity refusal is explicit; no successful eviction or disk durability is
invented. `forget_room` requires all room leases retired through their original
physical stop or completed CLOSE and terminal work, erases owned sensitive state
and recovers its exact charge. A logical room close need not stop a shared MQ.

Ready and deferred message work share one bounded slot buffer per room.
Membership changes retry messages awaiting a sender. Publications retry parked
messages whose signed parents, body references or carried epoch match. Retries
enter the queue in hash order without revisiting settled history. A bounded pass
lets other ready messages proceed when one needs capacity; member effects keep
precedence over later effects for the same contact. Service frame admission
reserves space for the epoch index before retaining a verified original.

The room caches its earliest resident deletion deadline. Subscription expiry
rechecks active transient messages; new inputs only add their own retention
candidates. Pending work stays under the same per-turn erasure budget.

Client mode requires at least three configured operation slots: one each for a
required dependency GET and a SYNC, with the rest available to ordinary work,
including optional history GETs. These quotas are separate from the byte budget
and event capacity.

Source/member/message/epoch/provider results bind an immutable `Binding` to the
original core, room, physical source generation, operation, member, original
canonical message hash, epoch, identifier and epoch revision. Slots cannot adopt
old generations or another Core. The core never moves a request to another MQ.

`attach_source` and `create_submitted` observe caller-owned native facts. `open/enter/close/synchronize` build the official requests. `take_work`
moves one original zeroizing frame or draft to its owner. `write_progress`
records exact bytes and complete local writes. Written is not an ACK, published
key, delivered message or member application. Only the original
notifications change those states. Sync preserves the original open/entered
phase and cannot reopen an already closing room. `source_requiring_stop` and
`next_deadline` let the native owner register finite alarms; cancellation
requires physical stop followed by `source_cancelled`, not an invented cancel
message. The native owner retains its original errors/partial-prefix/cleanup
facts separately; `source_stopped` updates this core's state only.

One Core explicitly selects its producer `Profile`; it does not guess native
endian fields or FILE NAME_MAX from content. The wire reset API requires
`Response::decode(input, Profile)` and `encode(Profile, output)`. Only the IPC
member-reset field is native order; ordinary network integers stay BE. Core does
not swap it again. Initial/reset MemberId requires a signed JOIN. A collision
notification retains the old sender ID and stores the proposed new ID until the
signed ID(new) transition; `prepare_assigned_identity` continues that work.

## Messages, contacts, permissions and history

Admission structurally decodes immutable originals, computes their canonical
hash and verifies the selected member or peer signature. Unknown signers
consume only finite deferred storage and grant no rights. A bad first signature
cannot poison a hash against a later valid signature. Same-hash incompatible
authorship is rejected; verified originals and deleted tombstones are immutable. Carried Sent flags never grant local-write authority. Local-send state requires
a matching original whole-write operation. Original sender hashes are
checked against serialized public keys or peer identities; context bytes
are retained without being treated as a membership proof.

JOIN, LEAVE, KEY, ID, NAME, peer/connection controls and application bodies
advance retained state. KEY/ID preserve contact identity and a one-way session
lineage; history ownership propagates to successors, never to an unrelated
session merely sharing a key. Closed sessions retain delayed history until the
iterative ancestry completion. A fresh completed-session rejoin gets a
new lineage with its own read bounds. A message's `ContactId` remains valid for
attribution after a [durable cut](ARCHIVE.md#retained-facts-and-recovery). Use
`resolve_contact` to access metadata only while its working row exists.
History uses verified admission sequence bounds instead of copying
every message map into every session. History walks use one mark per configured
message slot, supplied as caller memory or allocated once by the workspace.
Deleted messages preserve author, hash, parents and epoch while erasing
ciphertext and plaintext. Ancestor resolution and
session completion still progress through those links. Missing original hashes
are exposed and fetched through GET; Missing only completes its
matching Written GET, and logical rows can be explicitly retired.

Required protocol references are distinguished from optional history requests.
Repeated causes share the original same-source GET and its first deadline;
absence does not trigger an automatic retry. Stopped-source requirements retire
without being reassigned to another source generation.

DELETION checks session ownership and rejects epoch-message deletion and
forever delay. Its bounded delay follows the helper's timestamp+relative
remaining time capped at one minute. NAME uses first-NUL content. Normal
public-key contacts can be shared; anonymous contacts are scoped by the official
room XOR SHA512(member-ID) context. A legitimate key rotation into another
existing public key does not merge unrelated history/authorization lineages.

Discourse subscriptions use the member lineage and inclusive timestamp
intervals. KEEP_ALIVE renewals queue an original signature job and only a
echoed subscription updates the interval. Unsubscribe stops renewal;
expired original intervals are removed. Service mode prunes TALK payload older
than all retained subscriptions, preserving tombstone links. The DAG/frontier
classification uses the original outer kind: encrypted PRIVATE/SECRET envelopes
remain authenticated DAG vertices even when this client cannot decrypt them. Only successful AEAD plus inner-hash verification installs plaintext; no
recipient failure blocks unrelated later public messages. TRANSCRIPT is accepted
only for the matching own-sent original, same author lineage and intact
hash linkage. The Messenger crypto module supplies the cryptographic operations.

A causal dependency may continue from a whole-written GET and matching
Missing to a member-signed REQUEST on the same source and deadline. The
dependency credit allows this continuation while SYNC is waiting; the signed
predecessor comes from the member's authenticated history. A proactive Missing
from the native service enters through a separate signing port and cannot
complete a GET. REQUEST does not advance the room frontier.

## Epoch/group state and work

JOIN/LEAVE/MERGE construct immutable membership snapshots; missing epoch
references defer completion. LEAVE must actually remove an existing parent-epoch
member, avoiding the reference C absent-member undersized-allocation write. Announcement/group tables distinguish signed tentative confirmations from actual
MAC-checked key holders. Confirmation replacement does not inflate unique counts. Only valid complete cohorts contained entirely in the next member set can
ratchet a future key; a departing member who knew the old key prevents that
ratchet. Opaque key derivation uses exact sizeof-NUL EPOCH/GROUP
salts and epoch64 then identifier32. It exposes no raw key getter/hash.

Late parent keys propagate through a persistent, allocation-free cursor. Each
work unit checks one table position or sweep boundary, and repeated bounded
sweeps close multi-generation dependencies. Full-room announcements inherit
only from their signed first predecessor and never through LEAVE. Subgroups
rank the original parent candidates before applying key/cohort checks; a
selected revoked parent cannot cause fallback to another key. Derived keys and
their revocation ancestry commit together.

key-provider jobs install only original results; ephemeral expiry and
revision/generation checks reject late/replayed results. ACCESS validates its
original appeal/group, member, epoch and retained advertised recipient key before
HPKE+HMAC recovery. MAC-checked nonce admission rejects replay without letting
an invalid MAC burn a valid nonce. Group proposals check referenced signed
announcements, initiator identity, sizes and disjoint cohorts. Revolution verifies
the key MAC and nonce, invalidates future use and all dependent ratchets,
but retains opaque old capabilities solely for authorized historical ciphertext. Deleting an ANNOUNCEMENT removes its confirmation, rather than inventing a
REVOLUTION or permanently revoking a still valid identifier/key.

`drive_epoch` advances at most one original operation per turn, using the
existing official non-group ANNOUNCEMENT/APPEAL/ACCESS exchange. It requests real
key/ephemeral providers, announces an possessed key, responds to authentic
appeals, and requests unknown keys before declaring possession. Simultaneous
initial announcements converge by distinct signed candidate counts and
identifier order; an already possessed different key does not create a permanent
split. Actual SECRET messages needing a key get priority. Native/signature/key
results and echoed messages must be fed back before further progress. This is
wire-compatible scheduling using existing official consumers; no extra protocol
fields or private messages are introduced. A first-level GROUP proposal
references two distinct members' announcements; both may name the same
room-wide key. Higher levels require completed, disjoint groups at the
preceding level. The driver advances an admitted proposal through original
initiator key generation and ACCESS, participant confirmation, and
AUTHORIZATION to a previous group when its wrapping key is available. It uses
the original proposal lifetime. APPEAL applies to room-wide announcements.

With automatic group keys enabled, private rooms select parents from current
authenticated announcements. A rotated ephemeral recipient key gets a new
signed announcement for the same group key. Local refresh can proceed while
remote announcements expire. `AnnouncementTiming` takes the requested wire
lifetime and the local sign/send deadline from one clock observation. The
retained recipient key bounds both. Historical refresh derives the key
identifier from the authenticated announcement. The one-hour signed proposal
has its own deadline.
Native signing and sending also honor both parent announcements' deadlines.
The original local echo caps the next automatic retry wait at one minute.
Expired proposals release their group slots after pending key work settles if
they have no retained announcement or shared key. A locally generated key can
be discarded when every original use retires before writing bytes. Any
positive native write, exported key record or authenticated proof of external
possession retains the key. The room keeps the accepted identifier and its
original graph binding through message deletion. A later GROUP cannot reuse
that binding, and key transfer requires a live proposal.

Elapsed GROUP proposals and revoked cohorts release active admission capacity.
Retained keys and announcements keep their original slot and membership
provenance. History grows on demand within the message allowance and the
overall byte budget. A NAMESTORE lookup takes a group slot only after its
record authenticates. A revoked record enters historical storage directly.

AUTHORIZATION recovery authenticates the original192-byte body using its
wrapping-group key and carried HMAC. The core first checks the original source,
completed membership epoch, live referenced announcement/proposal, group
identifier order and next-level relationship. A referenced announcement's HMAC
must also match the recovered key. Only then can the target key be installed;
a conflicting possessed key remains a conflict. `prepare_authorization` binds
the same group/event relation to actual possessed keys before queuing signing.
The selected C receiver's omitted-tag defect remains outside Rust's receive path.

`seal_epoch_record` produces the encrypted official record from an admitted
opaque key. `complete_epoch_record` checks the original room/epoch/identifier,
valid flag and provider job, actually authenticates/decrypts the record, and then
installs the capability. Neither method claims NAMESTORE zone authorization,
retrieval, fsync or durability; those remain external ports.

## Host interfaces

A native client owner maps each original native epoch to the matching Source,
feeds `on_notification`, drains `advance` while `has_work`, and handles work
from `take_work`. Core encodes the body, including sealed PRIVATE and SECRET,
in the final frame and retains it while signing. The signer receives the
original binding, authorized public key, and message digest in `Work::Sign`.
Use the official Messenger signature purpose and return only the tagged
signature to `complete_signature`. Core verifies it and fills the signature
field in place. The caller supplies bounded `SensitiveBuffer` scratch for
opening PRIVATE and SECRET. The native IPC client takes ownership of
`Encoding::Ipc` work bytes; the peer transport carries `Encoding::PeerMessage`
as a raw signed peer message. Deadline expiry requires physical source stop.
Queued SEND does not confirm delivery or membership.

Use `on_notification_frame` to offer a complete IPC allocation to Core.
An admitted RECEIVE can keep the signed message in that allocation and charges
the full capacity. Core keeps a compact copy when the backing is disproportionate
to the message or exceeds the available budget. A capacity refusal leaves the
notification intact; a duplicate does not take its storage.

With caller-owned service buffers, use `take_service_signing_work(room)` for
signing metadata or `take_work_into(room, &slot)` to take a prepared wire frame.
A busy or short `ByteSlot` leaves wire work prepared; dropping the returned
owner erases its slot. A full event queue leaves the signing draft taken;
retry with the same signature before the original deadline. For a local
service signer, `service_commit_signature(binding, now)` moves the prepared
frame into history. If history is full, the job stays prepared with its
original frame and charge. See the [fixed-buffer signing example](tests/fixed_work.rs).

The official high-level close sequence is signed LEAVE whole-write, then a
separate CLOSE; an outer owner composes `prepare_leave`, its Written fact,
and `close` (no remote LEAVE ACK is invented). It must also map IDENTITY
changes, physical CADET/PILS/routing, daemon request/notification backpressure,
NAMESTORE record jobs, owned history commit/recovery, application callbacks
and frontend/REST delivery. Host adapters and service processes own these ports;
this crate supplies the pure state boundary.
