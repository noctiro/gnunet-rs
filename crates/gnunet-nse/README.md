# Pure NSE service engine

`gnunet::nse` supplies the allocation-free service owner, separate from
`gnunet::clients::nse` (subscription client) and the borrowed wire codecs. It
has no daemon, private key, runtime, proof-file descriptor or embedded Argon2
array. The host provides verified PILS identity announcements, original CORE
connections/subscribers, canonical logical times, optional jitter randomness,
PILS signing, borrowed PoW scratch and durability/native completions.

## Ownership and scheduling

`owner::Service<P,S>` bounds peers and subscribers and retains the official
64-slot history. Each peer token points to a slot and carries its original
instance and generation. Ordered indexes select peer timers and ready outputs
without scanning inactive slots. Equal deadlines keep the rotating peer order.

Immutable signing, transmission and notification snapshots prevent a late
completion from using a later identity, history slot, peer or subscriber. Equal
cancellation retains an issued signing tombstone until its original callback
terminates. Native hosts retain partial writes through completion or physical
retirement. Completion confirms a local write. Identity changes require hosts
to retire old native resources before committing a new validated announcement.

## Proof and estimates

Crypto admission checks purpose14/60 and rawproof8+origin32 with exact salt16
`gnunet-nse-proof` (no extra NUL). Default work15 performs Argon2id and
EdDSA checks. Configured work0 explicitly skips authentication and gains none of
that security credit. Distance remains the origin's signed claim, as in the
reference verifier; local generation exposes its internal native-timestamp-byte
profile without adding any wire field. Counter enumeration is only an internal
search order. Hosts allocate `WorkBits::memory_blocks()` blocks of type
`crypto::ProofBlock` and reuse them for proof admission and search. A zero
threshold needs no scratch.

Durable owners recover an absent state, a checkpoint with the first untested
counter, a confirmed proof or exhausted search. A successful candidate can
qualify local history only after its original typed write is acknowledged as
durable. Until then the owner can still accept authenticated remote floods.
The desktop host supplies the reference raw eight-byte proof-file format.

An IPC writer can use `notification_for` to target one subscriber or
`admit_notification` to choose the next ready subscriber in rotation. A refused
admission leaves the subscriber ready to retry. The writer retains the original
`NotificationId` until the complete frame is written. A repeated START requests
a fresh snapshot for the same subscriber. A newer revision makes idle subscribers
eligible without traversing the table and coalesces behind any outstanding write.

Current and previous rounds can accept a better flood; a next-round flood can
be carried forward. An unsigned local placeholder cannot exclude an admitted
remote claim until the local proof qualifies. Once it qualifies, a better or
equal remote candidate stays selected. Issued leases keep their original frames.

Durable owners derive the estimate from qualified history. West weights run
from `n + 1` to `2`, newest first. The estimate subtracts `0.332747` from the
weighted mean and is floored by the base-2 logarithm of the connected peer
count, with a minimum of one peer for the floor. Deviation is NaN for one
sample and zero for an empty history. The history owner updates the weighted
summary and maximum hop count together, so timers and subscriber snapshots can
reuse them. Default scheduling uses no randomness; `Config::randomize_delays`
enables bounded jitter.

## Host integration

The separate `gnunet-nse-host` adapter supplies caller-driven native CORE/PILS
composition, shared runtime subscriber sockets, original physical retirement,
and a fenced raw8 proof-file backend with explicit failure recovery. `gnunet-service-nse` supplies official configuration, early activation/control
capture, configured account switching before runtime setup and shared Unix
credential admission. These native owners retain the pure engine's leases;
they introduce no private NSE protocol or production C dependency.

Every `now`, round and wire timestamp is in absolute UTC microseconds. The host
uses the runtime clock and rechecks original deadlines on early completion or
clock rollback. CORE self-loopback contributes to the peer floor and publishes
the self-update when a local flood returns.

## NSE statistics observations

`metrics::Metrics` exposes seven cumulative counters and three gauges: the
checked linear estimate, connected peers, and the maximum observed history hop
count since the last round reset. Projection overflow preserves the last
representable estimate and latches a diagnostic.

Received floods, outside-round messages and lower-score pushbacks are recorded
at classification. An alarm that cannot generate a flood records lack of proof
before lack of history. Histogram-only `extra messages` and `cross messages`
are excluded from the ten statistics names.

`admit_transmission` counts a flood only after the host accepts it for CORE.
Hosts that lease frames separately call `transmission_admitted` after retaining
the original CORE send. An admitted flood increments the transmitted counter;
hop zero also increments the started counter. Hosts settle the returned
`TransmissionId` with `transmitted` after a full socket write or
`transmission_abandoned` after a refusal or retirement. Neither settlement
implies remote delivery.
