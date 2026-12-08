# TRANSPORT API

The `no_std` codecs implement official communicator IPC and TNG frames.
The `alloc` engine takes signing, entropy, time and storage as explicit ports;
use the [IPC host](../../adapters/transport-ipc-std/README.md) for native sockets.

## Address publication

The [address codec](src/own_wire.rs) signs the generation time and SHA-512
of the native address without its terminating NUL (purpose 29). Network
classification and PEERSTORE expiration are unsigned. The certificate proves
neither field nor address reachability.

Each communicator ADD owns an `AddressLease`, including repeated ADDs of the
same ID. Leases share address bytes but count separately toward quotas. Local
enumeration follows admission order; PILS FEED and the binary HELLO use the
unique canonical address set.

`Certificate` retains an immutable offer through signing and commit. Supply a
durably reserved generation timestamp and report the storage outcome; an
unknown outcome blocks new effects until recovery. The advertised cache expiry
keeps the original forecast, including zero and FOREVER. Renewal runs separately
with a 30-second floor and 12-hour cap.

`publication_record` returns a verified staged record or a committed current
record. Reuse requires live authority, a future cache expiry and a lease still
in the desired set. Pending signing, write or recovery blocks fallback.
The `current` view keeps history for withdrawal only.

`HelloCandidate` builds the canonical HELLO and attaches a verified signature.
The official normal signature authenticates metadata only. A committed nonempty
HELLO renews within 12 hours of preparation, even for FOREVER communicator
forecasts. An empty projection removes the publisher's record.
`PublicationBounds` checks the full PEERSTORE and PILS envelopes before admission.
See the [PEERSTORE publisher](../../adapters/transport-peerstore-std/README.md#address-publication)
for storage and IPC ownership.

## Direct queues and transmission

The engine accepts queues with MTU above 32 bytes and preserves the registered
reliability value. Unknown and unreliable queues use the
[acknowledged path](#unreliable-delivery) unless the sender chooses best effort.
Queue setup alone does not announce CONNECT. A queue needs a signed reachability
challenge or a sibling's still-live same-peer proof. Inheritance neither
authenticates a new address for storage nor emits another CONNECT. Control
frames use a fitting route without private fragmentation.

Each queued send owns its immutable, zeroizing payload. A whole direct send can
transfer it into the outgoing communicator frame; fragmented and acknowledged
sends retain it through settlement. Each admitted CORE send returns one
SEND_OK as local credit. Ordered sends wait for earlier first passes from
the same CORE owner to the same peer, independent of remote acknowledgement.
A partially staged fragment train without remote coverage blocks other
unfragmented, flow-controlled sends to that peer until the first pass ends,
the train retires or it begins tracking remote coverage.

Closing a CORE connection cancels its unadmitted attempts, even after SEND_OK.
Admitted attempts can still arrive. Each local SEND_ACK (1210) settles only
the original communicator, peer, queue generation and MID.

A direct DV transfer is complete only when its logical Job ends, its local
outcome is known and no original parent send row remains. If an interrupted Job
sent only a prefix, the outcome becomes `Incomplete` after all chunks settle;
the prefix keeps its actual local coverage. Failure or source loss takes
precedence. An active retry Job can have a local `Written` outcome without
being complete; cancellation ends that Job without settling remote delivery.

Each SEND (1209) spends one finite packet grant. SEND_ACK settles the attempt
without replenishing that grant. UPDATE (1222) adds grant, with MAX selecting
unlimited mode. A finite zero UPDATE leaves unlimited mode with balance MAX;
further additions are checked. Overflow on a decoded known queue returns
`ReceiveOutcome::Rejected` without changing metadata, creating a wire ACK or
closing the communicator. The reference C implementation uses modulo addition.

## Receiving and flow control

Reassembly is bounded globally, per peer and by declared body and bitmap
bytes. Identical overlaps and out-of-order fragments are allowed; conflicting
overlap fails before mutation. The four-minute expiry starts with the first
fragment and duplicates cannot renew it. Completed frames leave reassembly
before dispatch. Legal reassembled controls use their own handler; nested
fragment, reliability and DV boxes are not CORE payloads.

A partial-fragment FC (1203) callback and a remote attempt ACK (1217) are
independent of complete assembly or delivery. A completed payload deferred
for CORE capacity retains only its final communicator FC token. Fanout prepares
one immutable RECV frame before publishing to any recipient. Each recipient has
its own capacity receipt; shared bytes are wiped when their last owner
releases them.

The ACK codec accepts up to 2,730 entries of 24 bytes, independent of the
engine's 64-entry batching limit. Batch pressure can drop an old unsent ACK.
The 32-bit prefix is a counter; each entry carries its UUID and 64-bit delay.

FLOW (1221) starts with a 128 KiB cumulative grant. On accepted FC, the
next offer is the default plus reported outbound bytes and newly released
local bytes. Sender time filters stale reports; a backwards sender sequence
resets outbound debit. Reported byte counts may decrease after a reset.
Overflow rejects only the remote message without changing the flow. A lower
grant cannot revoke bytes already in flight, so receiving checks actual
retained capacity. Separate control capacity allows progress while ordinary
byte or CORE windows are closed.

`sync_ready` reports NAT-burst synchronization. A false value alone does not
request another FLOW. Initial announcements, changed grants, stale echoes and
blocked-window recovery use the 100 ms minimum interval and 150 s keepalive.
There is one pending challenge per route and one pending FLOW per peer.
Removing a route retires its queued work; other routes can still serve the peer.

CORE RECV_OK replenishes an aggregate four-entry initial window, with no
operation ID or wire generation. Fanout can take the window below zero.
Unknown/lost-link grants are ignored; a current grant never proves delivery.

CORE SEND allows 65,495 inner bytes. The outgoing and incoming communicator
IPC prefixes reduce their inner limits to 65,487 and 65,447 bytes, respectively.
Fragment sizing fits both envelopes. The C incoming API narrows the total size
to 16 bits; an inner size of 65,448 exceeds that boundary.

## Unreliable delivery

Retries consume packet grant and wire bytes again, skipping confirmed ranges.
A fragmented original keeps its 8-byte message UUID and uses a fresh 16-byte
attempt UUID for each 1214 retry. A whole 1216 retry may reuse its UUID.
Once fragmented, an original stays fragmented even if MTU grows. A delayed
whole-box ACK can still confirm the same original after it changes to fragments.

Remote ACKs match the peer and a retained attempt's byte range and may arrive
on another queue or communicator. Wrong-peer, unknown and duplicate ACKs cannot
settle a different original. Remote settlement can release the payload before
the local SEND_ACK; that original local attempt still drains independently.
CORE preference bit 16 selects best effort without retaining remote ACK state.

Remote metadata admits at most `Limits.messages` records, four delayed UUIDs
per span, `min(32, ceil(messages/2))` records per peer and
`min(8, ceil(messages/4))` per original. A full original quota still allows
due retries. Payload and Job budgets are shared. Outgoing byte-coverage
bitmaps have a separate `messages * 8192` byte budget, observable through
`retry_bitmap_bytes`; incoming bitmaps count against receive capacity.

The supplied microsecond clock drives an RTO of at least 40 ms (4 s default),
with exponential backoff capped at 60 s and original retention of four
minutes. Local unreliable callbacks expire after 5 s without restoring grant.
A remote receiver may redeliver 1216 after ACK loss; a fallback from 1216 to
1214 has no common receiver-side logical ID.

## Deferred work

`ReceiveOutcome::WorkDeferred` or `WorkStatus::Deferred` means input or timer
effects have committed but transmission resource preflight refused the original.
Inspect the bounded causes with `deferred_work()`. Only `retry_deferred`
reattempts the retained send; ordinary receive and tick continue unrelated work.
Expiry or owner retirement releases it. The receipt grants no route, ACK or
cancellation authority. Handler, storage and system failures can also follow input
commit but are not covered by deferred retry. Do not replay consumed input.

## Address discovery

An address hint (1302) selects a registered communicator by prefix. It has no
application reply. A still-valid queue keeps its validation schedule; a fresh
hint can restart an expired challenge subject to its retry floor. An address
without a queue triggers QUEUE_CREATE (1206) with the peer and a unique opaque
request ID. CREATE_OK accepts the request; only the signed challenge exchange
(1303/1304) proves reachability.

Pending creates belong to the original communicator and use separate
`control_messages` and `control_bytes` bounds. They survive CREATE_OK and end
on matching queue setup, failure, communicator retirement or 60 seconds.
Closing the application connection leaves admitted creates in place.

Connection demand (1300/1301) can request connectivity with background or
zero-bandwidth preferences. Preference bits are preserved without promising
bandwidth. Duplicate start and unknown cancel on the same MQ are protocol
errors. Canceling or losing the MQ withdraws its demand without retracting
admitted creates or routes.

Drive discovery with separate scheduling and UTC samples through the
[IPC host](../../adapters/transport-ipc-std/API.md#native-framing-and-storage).
The request table uses `Limits::peers` and polls the earliest due demand.
A connected peer stops receiving new leases; losing its last path starts a
fresh search with a new cursor and backoff. Stale callbacks cannot advance
the engine clock.

## Validation signing

`Signer::validation_mode` selects immediate signing or a deferred effect.
Each deferred effect binds the original route, communicator, peer, signer,
purpose 35 region and echoed origin. Its pool allows at most
`control_messages` effects and `control_bytes / 48` signed regions.
A full pool can decline one challenge without replaying its IPC frame.

Claim the effect after the signing port admits it, then use
`complete_validation`. A signing-port refusal leaves an unclaimed effect;
an enqueue capacity error also leaves the effect available. Completion checks
the original snapshot and live route. The effect expires after 60 seconds or
on route/MQ retirement, which the host must propagate to the original service
operation. Partially written bytes must drain on the original MQ or it must
close.

## DV routing

The `dv` codecs implement official LEARN (1218) and BOX (1219).
`Learn::verify` checks the initiator and all hops against their neighboring
identities and challenge. After AEAD succeeds, `Plaintext::verify_signature`
authenticates the payload. Forwarding preserves the encapsulation, nonce,
MAC, ciphertext and `orig_size` and locates ciphertext from the received
frame length. An owned BOX can reuse its allocation for forwarding or SEND
when its prefix capacity and the byte budget allow.

DV BOX can bypass FLOW without bypassing fragmentation or resource limits.
The engine checks the original queue lease at ingress and send admission.
`dv_try_native_incoming` registers an `Ingress` only after Actor admission.
A staged packet holds an `InboxId`, original deadline and storage charge;
refusal retains the packet and issues a fresh claim. Actor settlement needs
the admitted `Ingress`; dropping staged input settles the communicator flow.

`Routes::new` uses caller-owned slots and inline paths without allocation.
`Routes::new_compact` allocates path storage by hop count. Both backings keep
the same ranking and expiry rules, at most three paths per target and 17
peers per path, reject loops and check the first hop on selection.

Confirmed routes need a live, actually written discovery nonce; passive
signed paths have no RTT. Remote signed monotime, local monotonic time and
UTC are separate. Passive path admission requires generation-matched
replay-load and STORE outcomes. A newer watermark gates new incoming packets
without revoking an admitted passive route before its own loss, expiry or
replacement. The [native DV bridge](../../adapters/transport-dv-bridge-std/README.md)
publishes Actor route leases; the Actor owns cryptography and durable replay.

## Peer liveness

Inbound activity resets the liveness period. On its first expiry reachability
is revoked before validation work, preserving any pending challenge and retry
target. Without a pending challenge, start one recovery attempt with the
one-second retry interval and five-minute unconfirmed bound. Output pressure
can delay CORE loss and credit notifications without restoring the route.
An expired send awaiting credit retains its charge and cannot transmit again.

## Monitoring

The engine projects current queues and host-supplied read-only paths through the
[monitor codecs](../gnunet-wire/src/official/transport_monitor.rs).
Snapshot END follows full selected enumeration. A failed or full observer
retires with its cause. Observations confer no routing or delivery authority.
See [native monitoring](../../adapters/transport-ipc-std/API.md#native-framing-and-storage)
and the [CLI](../../apps/gnunet-cli/commands.md#transport-monitoring).

## Queue selection

Among eligible direct queues for a peer, choose the highest advertised
priority; ties keep admission order. A route-bound job stays on its original
queue. Other jobs may use a virtual path when no direct queue can stage the
next frame. Every send with outstanding CORE credit needs an output slot for
that credit. A direct send also needs a communicator output and callback slot.
A virtual send needs a staging slot and is charged for the full retained
allocation, even when it moves a whole frame from the job.

## Virtual paths

Each peer can have one installed virtual path. Its deadline gates new sends;
only the original handle can withdraw it after expiry. Replacement or source
retirement makes that handle stale.

A path supplies its inner MTU and BOX overhead together. The engine may stage
the inner frame with reserved prefixes and charges full backing capacity.
Admission transfers the allocation to the Actor; refusal retains the
frame, position and deadline. Send selection prefers the oldest eligible
control, then the oldest eligible stream head (by source, submitter and
target). Refusal blocks that stream; admission, expiry or cancellation
advances it independently of callbacks. Admitted work keeps its slot until
the original callback settles.

Withdrawal removes only that source/peer's virtual visibility. Output-slot
refusal leaves the path installed; encoding allocation failure after
withdrawal returns the error with reachability revoked. A same-peer
replacement cancels old staged attempts without dropping CORE or restarting
Jobs. Admitted attempts keep their original path and receipt.

Remote ACKs (1217) can use the current virtual carrier even without a
physical queue to the ultimate peer. Batches use the original receive times
and current carrier MTU. Expiry begins with the earliest receipt; a path
change cannot extend an unsendable ACK indefinitely.
