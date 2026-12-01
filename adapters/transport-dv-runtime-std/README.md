# Actual DV runtime actor

`Runtime` is a caller-driven native runtime library for Unix and Windows. It uses the admitted PILS client, DV crypto/cache, independent durable DV Provider, and BoxAdmission gate. It creates no hidden Tokio task, implicit Resolver, thread, socket, entropy provider or disk worker. The caller drives a fresh PILS client to its public identity, opens the marked `TransportDv` Provider, supplies one crypto Source for that original local PILS epoch, and lends the compact route directory, cache, replay and loan storage. `new` verifies ready identity/epoch, no tracked logical operation or copied native output, and pointer equality of the original shared RuntimeClock Arc. The separate pure Source constructor is not itself an MQ authentication receipt.

This actor is composed with the shared Engine through [transport-dv-bridge-std](../transport-dv-bridge-std/README.md). The standard [TRANSPORT service](../transport-service-std/README.md) constructs and drives that composition through `foreground` → `session` → `dv_program`, including the original physical input/FC leases, direct-neighbour generations, output receipts, authenticated final delivery, scheduling and durable sender stamps.

## Implemented paths

- `attach(DirectQueue, reverse_link)` registers a queue from the Engine's current validated view. The neighbour retains that original queue generation and gets a distinct Actor lease; native admission rechecks the queue. The coordinator detaches the exact neighbour on queue loss. `reverse_link` records the caller's bidirectionality observation and does not authenticate the end-to-end peer.
- `receive` validates one complete official1218/1219 frame and its recipient/source structure, reserves bounded metadata/bytes, and makes a fallible immutable copy before accepting the caller's original `J` attribution. No FC ACK or CORE delivery occurs here.
- `receive_with_budget` keeps the original input's canonical and native targets. A fitting receive allocation transfers on acceptance and is charged at its retained capacity. `InputBudgetExpired` returns the original caller debt. Source, PILS, clock and actor-bound failures retain their own causes.
- LEARN processing performs initiator/purpose37 and all purpose36 hop verification. Actual Routes source gates use Provider load, exact store admission and exact private commit receipt before passive route installation. A busy Provider retains the original requested load/store phase; it cannot strand the Routes pending bit. Failed/canceled original source work is retired before a later fresh load. Confirmed paths require the original challenge/stamp probe and an whole-write timestamp. Probe RTT/residence/scheduling use independent nondecreasing native elapsed time, not UTC or remote monotime.
- `probe` actually obtains caller entropy, registers the original challenge, admits purpose37 signing to the existing PILS MQ, verifies its exact result and exposes official immutable bytes. `forward_learn` actually admits/validates purpose36 for the original predecessor/challenge/selected successor and appends the original hop with native residence time. Forwarding/fork selection is an explicit bounded caller policy: inspect `learn`, choose only registered neighbours, call `forward_learn`, then `finish_learning`. All selected outputs and the original input attribution remain retained through outcomes. This does not duplicate C's internal fork scheduler.
- A BOX with remaining hops selects the farthest registered direct shortcut and moves only its header over the skipped hops. The remaining hops and ciphertext stay at their original addresses, and the forwarding output takes the same allocation. When the output directory is full, the input keeps its original targets and waits for capacity. The original input attribution and flow debt remain until the forwarding output terminates.
- Final BOX uses fixed receive material, or admits the exact PILS DHKEM operation and validates its original identity/epoch/result. Every packet gets AEAD and exact sender purpose30 authentication; signature caching only follows the existing exact-statement rules. Each new material epoch captures its own fixed canonical/native lease, capped by the original Source guard, adopted identity, source native deadline and explicit material lifetime (default300s). Hits preserve that epoch; neither the first packet nor its route shortens later packets. Each packet retains its own original canonical/native budget. A receive hit that expires or is replaced before use returns the same input to a lookup/KEM miss within that unchanged budget; authenticated/opened grants and immutable output no longer depend on the cache lease.
- `box_admission` persists the sender floor and rechecks it with the same provider before live replay admission. `delivery_binding` exposes the original grant's checked routing metadata. `try_deliver` rechecks the grant's source and deadlines, offers its authenticated frame, and retires it on successful Engine admission. A refusing callback leaves the original frame available for retry. Native flow-control completion is separate.
- Outbound `send` selects an eligible route with a registered first hop and seals the inner frame in its final BOX buffer. On a material miss, the same allocation holds the inner frame while PILS signs. `send_with_options` can take a staged Engine allocation on acceptance. Each packet seals once with a unique nonce; native partial writes reuse its sealed bytes.
- `try_stage_output` hands the immutable packet to the transport job and retains only the Actor's original metadata on success. Refusal preserves the packet and its bounds. `check_staged_output` checks that lease before native admission. `queued`, `exposed`, `written`, and `output_lost` record separate physical facts; only a whole probe write starts RTT. Local completion can precede the transport job's remote acknowledgement or retry.
- Callback cancellation keeps exact original PILS operation retirement metadata; native hard guard runs before canonical sampling and actually closes the original MQ after finite suffix grace. First partial input, original source lifetime and each original task have finite immutable native bounds. Source/clock failure physically closes PILS before pure Source/cache/replay retirement; no request is replayed to a fresh source. Every canonical/source sample failure in admission/poll closes the actor's own physical source.
- Receive slots are shared across all peers. The owned mode decrypts inside
  the original received frame and retains it through durable admission and
  delivery. The borrowed mode uses caller scratch and output slices. Both
  erase their plaintext on cancellation, refusal or completed delivery.
- `close` is clock-free and closes the owned PILS source, recycles each live proof loan, independently requests worker stop and retains first cleanup error. It does **not** pretend to close the external TRANSPORT owner: queued outputs remain `AwaitPhysical`, `RetireOutput` and `retirement` identify the exact originals, and `native_outputs_pending` remains nonzero until actual `written`/`output_lost` callbacks arrive. `take_finished` returns original `J`, disposition and original optional disk debt for the FC owner. Returning a buffer/origin is not a remote application ACK. `shutdown` actually drains/joins the original Provider worker; fsync/rename may block in the OS. `take_buffers` returns erased caller loans after source retirement.

`try_take_output_finished` synchronously hands off only the external non-clone
origin. The same completed row, neighbour, original bounds and
outcome stay in Runtime until success. A refusal restores the returned
same origin in that slot and creates no scan debt, wake, source or native fact. The closure cannot change the recorded outcome or borrow the Runtime again. `take_output_finished` uses this boundary too. The private finished state carries
its actual `WriteOutcome`; there is no separate optional result which could
strand an otherwise terminal row.

Cancellation collects the first failure and first independent cleanup error
while visiting every original child. A refused PILS cancellation still joins
that same operation's quiescence with its bounded retirement ledger; an
unknown result, full ledger or unrepresentable target physically fences the
original PILS source and completes the actor's remaining local cleanup. Provider
operations retain their existing worker ownership through completion/join. Queued external TRANSPORT outputs keep their physical retirement debt. Actual
Written and Lost callbacks are saved even when independent probe/RTT cleanup
refuses; the caller never needs to repeat a physical fact.

Incoming `receive`/`receive_with_budget` return `InputRefused<J>` with an
explicit `InputRefusalDisposition`. Each capacity/copy, packet-shape,
original-budget or shared-authority step selects Deferred, Rejected, Expired or
Source, respectively, and returns the same non-Clone origin before input
admission. A rejected stale neighbour or truncated frame is input-scoped, not a
claim of peer malice or Actor source loss. Shared Clock errors retain Source
scope even when their numeric cause equals a packet or capacity error. Incoming
admission rechecks the PILS identity/epoch; the disposition itself does
not prove a physical close. Outbound `Refused<J>` remains a separate contract.

## Bounds and costs

Input, output and neighbour counts have separate limits. The direct queue table
grows on attach and releases its storage after the last detach. A peer remains
reachable while any of its queue leases remains registered. Each retained packet
is charged once by allocation capacity, including hidden prefix space and
space kept after route compaction. Forwarding and final-hop authentication
move the buffer with its charge. Discard, successful output staging or
retirement of an authenticated receipt releases the corresponding charge.
The limit excludes allocator overhead. A compact ingress copy can be accepted
if the original allocation has headroom and only the visible frame fits.

Input and output tables grow within their limits on admission. Completed or
canceled input processing releases the carrier buffer before its origin is
collected. Compact target indices cover local BOX order and pending signing
jobs. A terminal result removes the order barrier even when its receipt is
still retained.

Caller storage bounds route, probe, source, key and replay records.
`ReceivePlan` bounds concurrent BOX receipts and maximum frame size. Owned
slots need no extra packet buffers. When all slots are held, the original
input waits within its existing deadline. Material owners enforce the
original epoch lease and packet budget before installing a signing or KEM result.
Cancellation removes the pending job, so a late completion cannot install its
key. The default material lease is 300 seconds. Per-poll work is bounded by
`quantum` and routes by the official 16-hop limit. Full replay tables refuse
new entries while their existing entries remain live.

`Step::Failed` carries an inline `FailureContext` captured before the original
transition consumes state or cancellation changes its phase. It retains typed
input/output phase, original row/source targets and adopted identity expiry,
the original neighbour lease, and bounded parent/planning/physical-callback
facts. Native guard failures have no canonical observation; other paths reuse
their existing sample without reading the clock again. Input age is native
elapsed time at the snapshot. Context contains no frame, key, proof loan or
application `J`, and creates no queue or refreshed deadline. An actor's false
queued/exposed flag is not independent evidence about the external native
owner; that owner's original transfer/cursor observations remain necessary.

A failed `Forwarding` input also snapshots its unique retained child output by
matching the original parent token before cancellation. `forwarding_child`
contains that existing output's token, exact phase, queued/exposed observations,
retained outcome and unchanged budget. It contains no bytes or new owner. No
match or multiple matches produce `None` without changing failure/cleanup; the
snapshot cannot authorize Written, FC release or reconstruction of an output. The existing token enumeration and native bridge's original transfer facts are
still required to distinguish staging, physical admission and packet callbacks.

## Runtime composition

The bridge consumes original accepted physical frames and reassembled outer bodies with their queue generation, FC lease and first expiry. It tracks direct neighbours and maps immutable output admission, positive exposure, whole writes and loss through the existing Flow/reliability queues. Verified `Granted` bytes enter the shared fragment/control/CORE path with their authenticated ultimate sender. The service supplies bounded probe/forwarding scheduling and durable local sender-monotime reservations. Epoch retirement retains old physical output and input debt until settlement, closes the original PILS source and drains its provider before a replacement allocation.

Independent original source IDs never enter wire. This actor owns its PILS and durable DV provider; external TRANSPORT, communicator and application owners retain their separate lifecycle and completion contracts.

`TaskBudgetExpired` identifies expiration at an existing input/output token or
explicit original budget. Callers retire that same task and keep independent
work alive. Source clock/identity/native-source failures retain their original
error variants. A positive packet write remains Written when only its RTT
probe observation has expired; no successful probe is inferred.
