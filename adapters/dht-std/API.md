# DHT service host API

The caller retains its listeners, SharedClock/Resolver, Instances, stop latch and entropy port. `Server::new` reserves bounded metadata and native CLIENT owners; enabled direct IP explicitly binds its UDP sockets and samples interfaces. It does not read a private key. `poll` fairly drives the enabled underlays, original PILS, local IPC and the same original DHT network work. The GNUnet underlay owns CORE, NSE, PEERSTORE HELLO monitor/STORE and TRANSPORT application sources; an IP-only configuration does not construct or poll those native clients. Startup requires a verified PILS identity. If CORE is present, readiness also requires its first INIT_REPLY to agree with PILS.

CORE peer tokens and DHT peer/job tokens remain bound to their original generations. HELLO addresses are verified public metadata/dial candidates, not address authentication. Purpose6 path signatures and purpose7 local HELLO signatures share the same PILS queue, with distinct typed targets and original operation/identity facts. A whole native FIFO admission is distinct from whole CORE writing and remote processing. Partial/unknown writes are retained as original source facts and never replayed as PUT success. Local GET/PUT/monitor/HELLO commands use the same volatile cache and bounded owner. The ordinary HELLO cache ingress uses the installed BLOCK validator and the block's own expiration; it invents no publisher MQ.

Original canonical and native bounds are separate. Original job bounds are captured before business work and never renewed by peeking/polling/clock revision. Native guards precede canonical/provider polling; issued signature tombstones last until a callback or physical source retirement. Continuous monitoring has no daemon-wide deadline; a new finite monitor admission follows old source retirement. `begin_close` closes admission to the original owners, and `poll_close` drains CORE returns without a clock/Resolver. An established PILS connection loss returns the original cause as a terminal error, even when shutdown drains successfully. `into_report` preserves unresolved prefixes and does not authorize quiescence.

The heap cache runs in the DHT owner. It reclaims sparse row storage after
expiry or eviction without copying the surviving payloads. A configured SQL
cache runs on one worker and retains no authority to send a reply. The DHT
owner retains at most one fetched batch and validates it in bounded slices,
checking the original query or peer route before accepting each row. Other
reactor sources can run between slices. Normal shutdown discards pending rows
and waits for worker retirement; the cache has no restart durability.

The standard SERVICE executable supplies configuration and original process resources to this native service composition. The ordinary neighbour controller starts an autonomous self-identity-hash HELLO search on the first logical DHT peer, pauses when the last peer retires, and schedules subsequent rounds using the reference minimum/jitter policy. Its same original round budget survives capacity refusal; resulting GET jobs still use the existing native Work ownership. Verified HELLO RESULTs feed a separate bounded address-candidate queue, alternating with PEERSTORE candidates; a candidate is consumed only after selected-underlay admission or a retained explicit address rejection. This is candidate validation, not authenticated reachability or a remote ACK.

An explicit `gnunet-dht-hello URL` asks the underlay to try the verified URL's
addresses even when `[dht] DISABLE_TRY_CONNECT = YES` disables automatic
discovery. Offering a URL does not publish it in the cache or PEERSTORE.
Both manual and automatic discovery skip the local identity. A new peer
needs space in its routing bucket and the peer table; an existing peer may
offer another address even when either is full.

Accepted local PUTs that have not entered any original CORE FIFO retain a
bounded original intent. This covers startup with no usable peer and safe
rerouting only after old unadmitted frames/signatures actually retire. A real
new peer wakes those intents. Any native FIFO admission permanently
ends the intent's retry authority, including later source loss or Unknown;
already prepared multicast siblings retain only their own original job debt. Client disconnect does not undo an already accepted service-owned PUT. This
adds no PUT acknowledgement: official message152 remains a TODO, and client
whole writing, service-local acceptance, native FIFO admission, whole writing
and remote storage/replication remain distinct facts.

The queue defaults to 1024 intents and 8 MiB of charged payload capacity.
Validation and output admission precede payload retention. A large IPC PUT
can move its receive allocation to the intent, cache and pending peer sends.
Each retention budget charges the full allocation, including the hidden IPC
header. A tight budget falls back to an exact payload copy. On backpressure,
the original frame remains ready for retry. Cache eviction leaves the intent
and queued sends valid. The original canonical retention is at most five
minutes and never exceeds the block's original expiration; retry spacing is
at most five seconds. Count/bytes and shorter finite lifetimes are explicit
`network::Limits::unrouted_put*` policies. The native owner binds each PutId to
its first pre-admission native anchor once; all later frame/signature targets
also stay within that original hard, including after clock rollback. Known
output backpressure sleeps until capacity/routing changes or the original
bound; allocation/provider failures are not silently reclassified as pressure.

Each genuinely new unsubmitted attempt rechecks the installed BLOCK verifier. A semantic rejection retains its original intent/source/time metadata and
category separately; it does not become an empty result, successful routing or
a new request. Existing signature callbacks, CORE completions, source epochs,
positive prefixes and Unknown retirement remain with their original owners.
`NetworkOwner::admitted` returns the original `PutId` on its first FIFO
admission. The host removes that intent's native deadline directly. Other
frames, including siblings of a submitted PUT, keep their captured bounds.
`PutStats.submitted` counts those first FIFO admissions.

## P2P monitor last-hop classification

Received peer GET/PUT observations retain their original options and add
`LAST_HOP` only when all original forwarding jobs retire without native FIFO
admission. The first admission settles the observation immediately. Pending
signatures and their issued tombstones remain attached until their actual
terminal event. The decision changes only the local monitor notification.

Each peer GET/PUT observation stores one encoded frame and its original monitor recipients.
`monitor_fanouts`, `monitor_frames` and `monitor_bytes` default to 256 groups,
128 recipient frames and 1 MiB. The last two limits charge each recipient's
frame independently. The host holds at most one handed-off output per lane
and alternates peer monitor and ordinary local admissions per recipient.
For ordinary local output, query replies and the monitor notice from one
block share the payload. Matching monitors also share the notice prefix.
Each native FIFO keeps its own credit and write cursor. GET STOP and
MONITOR_STOP prune their own pending deliveries; disconnect prunes both.
A new subscription cannot restore a pruned recipient.

## PUT path-size truncation

Before allocating a forwarded PUT or asking PILS to sign, the business owner
fits its route to an explicit `PutFrameLimit`. It keeps the longest borrowed
suffix of original signature elements and sets the truncation boundary to the
last removed signer. Existing truncation boundaries are replaced only when
further elements are removed. Zero retained elements still preserve the new
sender's original predecessor. Payload, expiration and retained signatures are
unchanged. New boundary bytes are included before choosing the suffix; a payload
that cannot fit still fails as `TooLarge`. An oversized old full path need not
pass u16 encoding before it can be truncated.

The standard native owner fixes the carrying limit before constructing any
business/provider owner. A whole DHT message is nested in a four-byte DHT_CORE
message, then in a CORE_SEND frame. Its cap is
`min(core.frame_bytes - 48, 65487, 64512 - 1) - 4` (64507 bytes for the default
CORE profile), further restricted by a smaller explicit caller policy. Aggregate
queue/source budgets and IP MTUs do not substitute for this per-message bound. The same selected fields determine encoding and original PILS signing material. This implements PUT processing in the public [LSD0004 draft07 section7.3.2](https://lsd.gnunet.org/lsd0004/draft-schanzen-r5n.html#section-7.3.2).

Only PUT size handling changed;
RESULT policy and original MONITOR/FIFO/Unknown/signature retirement semantics
retain their prior scope. No codec, model, signature, native or peer execution
was performed.

## Opaque unknown-type PUT transit

The selected BLOCK registry exposes its installed-type membership
independently of a block operation's result. `NetworkBlocks::type_capability` is
explicit and fallible; a missing/unavailable provider is an error, not absence. The built-in implementation uses the same real `Context` registry lookup.

A received peer PUT whose concrete type has no installed handler follows opaque
transit: original type/key/payload/expiration and normal routing, path validation,
size fitting, signing and MONITOR ownership are preserved. `Outcome::OpaquePut`
asserts no payload validity, cache admission, local query match, FIFO admission
or remote replication. A matching monitor observes one encoded notice shared
by its original recipients. ANY=0 is rejected before capability selection.

For an installed type, invalid blocks, unsupported algorithms/operations,
provider errors and resource failures retain their original rejection. None is
reclassified as opaque data. This implements the distinct unknown-type PUT
behavior in [LSD0004 section7.3.2 step2](https://lsd.gnunet.org/lsd0004/draft-schanzen-r5n.html#section-7.3.2)
and the fixed official receiver. GET, RESULT and local command policies remain
separate.

## Recorded-path recovery and RESULT reserved fields

The routed-message receiver verifies the underlay sender's separate
last signature first. A bad sender signature always fails. An Authentication
failure in an earlier recorded element removes that element and its prefix,
retains the exact predecessor boundary and verifies the surviving suffix again. A failure in GET removes all PUT elements. Other primitive/provider/resource
causes remain original errors. Strict whole-path proof APIs remain available
with the failure reason; they do not silently apply recovery.

The native business path carries updated flags, boundary and both PUT/GET
segments consistently into forwarding, monitoring and cache admission. Untouched
segments are borrowed; only the segment extended by the sender signature
needs an owned buffer. Original payload, expiration and surviving signatures
remain unchanged. Opaque PUT, size fitting and original job retirement retain
their existing separate semantics.

RESULT wire decoding retains its raw reserved16 field, including nonzero values. Forwarded RESULTs encode that original field unchanged. New local/cache replies
explicitly originate zero. This follows public LSD0004 section7.5.1; the fixed C
receiver accepts nonzero but its forwarding path clears it, a documented source
difference rather than a Rust requirement. No extra field is added to the wire.

## Opaque GET/RESULT and ready-response priority

Installed-type membership belongs to the common fallible `Blocks` contract. Local and peer GETs preserve an absent type's original XQUERY and serialized
RESULT_FILTER without invoking an unknown codec or inventing a nonce/filter
format. ANY remains a separate valid wildcard; concrete PUT/RESULT type0 is
rejected. A missing group from an installed handler is distinct from absence,
and installed validation, operation, provider and resource errors remain errors.

Unknown RESULTs retain their path/sender verification, query key/type and
original local UID/QueryId or reverse-route correlation. Borrowed reply metadata
avoids constructing a trusted Entry or another whole-payload copy. They never
enter trusted cache/local matching or produce Last. Independent payload-hash
seen state is allocated on demand, with per-route count and aggregate element
bounds; output reservation precedes committing it. This follows the public
unknown-type processing rules even where the fixed C receiver drops unsupported
RESULTs or serializes an absent filter as empty.

Payload-level filtering matches the fixed C local consumer. It does not promise
lossless enumeration of identical bytes under every BTYPE. Concrete Last is
conservatively More for ANY, consistent with the C local wildcard path. For an
ANY candidate, the concrete query validator's explicit No means only that
this implementation is Irrelevant; the original wildcard request survives unchanged. Generic malformed/unsupported/provider errors are never caught as that No.

Pending constructors retain a typed Get/Put/Result class. A borrowed bounded
iterator prefers RESULT while preserving order within classes. Native selection
skips busy resources without copying their payloads. When the original carrier
has credit, the borrowed prefix and payload go directly into the final CORE
message or UDP datagram. Original
retirement requests are issued idempotently and do not block an independently
ready send; they retain their tombstones until terminal/physical closure. Already issued signatures and admitted CORE requests are not preempted. The
existing CORE priority field uses URGENT2 for RESULT and BEST_EFFORT1 for other
DHT payloads; critical-control3 remains separate. No wire field was added.

## Recent reverse routes and terminal replies

Reverse routes occupy a deque that grows on demand in original admission order.
A new GET stages its filter, query and outputs before reserving a route. At
the configured cap, it replaces only the oldest admission. Repeated requests
merge in place and keep their original expiry. The table releases its storage
when empty.

When deadlines follow admission order, the front supplies the next expiry
and only the expired prefix is removed. A backward clock observation can put
an earlier expiry later in the deque. The table then caches the earliest
deadline without changing eviction order. A clock tick before the earliest
deadline does not scan the routes in either case.

A cache FILTER_LAST response removes an existing matching reverse route or
avoids creating a new one. A genuinely terminal forwarded RESULT removes that
reverse route after successful output/cache preparation. Multiple result updates
commit in one stable pass using original increasing indices, so deleting one
entry cannot redirect a later update. ANY's conservative More and opaque
nonterminal filtering remain separate; only a Last closes metadata.

Eviction/Last drops that route's own filter/seen state. It does not cancel, renew,
replay or claim completion of original signatures, pending frames or admitted
CORE work. Those physical debts keep their original Job/Peer and bounds.

## Forwarded fields and received blocks

The peer table grows on admission and releases its allocation when empty. Each
live source keeps its routing key beside its authenticated identity. GET and PUT
planning borrows those keys in admission order and reserves output slots for the
selected destinations.

Peer forwarding preserves the received 16-bit replication level. The routing
planner bounds fanout independently. Local GET and PUT admission follow the
[DHT service contract](../../crates/gnunet-dht/README.md).

Before RESULT processing can commit terminal route/query changes, the owner
captures whether its original query hash has a live reverse route or local
query. An unmatched RESULT retains bounded independent monitor observation,
without allocating a trusted cache entry, delivering a query reply or creating
forward work. Duplicate/irrelevant replies do not imply an absent query.

Only installed and validated HELLO blocks enter discovery. HELLO PUT and RESULT
feed the same TRANSPORT hint path, including valid RESULTs without a pending
query. The `try_connect` setting, address bounds and physical owners apply. A
hint does not establish a connection. A PEERSTORE observation retains one
canonical HELLO_URI frame.
The cache uses its block slice, and the dial cursor advances only after the
original address is settled. Backpressure keeps that address available.

A local PUT for a nonzero block type whose handler is absent follows the
same original bounded network PUT intent and retry path as a validated local
PUT. Type absence grants opaque transit only. It does not construct a validated
cache entry, satisfy a local query, or claim storage, replication or remote
processing. The local PUT monitor may observe the submitted bytes. Wildcard type zero remains invalid for PUT. An installed handler's malformed,
signature, key-association, expiration or unsupported-operation refusal remains
an error; a provider failure cannot be reclassified as handler absence.

An unsubmitted retry rechecks the registry capability. An absent type
keeps its original bytes/options/key/expiration and original retention target;
a newly installed handler must validate before a new handoff. The first real
native FIFO admission permanently retires that intent as before. Disconnecting
the submitting local MQ neither fabricates a send receipt nor replays an already
admitted PUT. The three new pure boundary
cases compile without execution. Native and official interoperability behavior
remain unverified for this revision.

## Direct IP composition and own HELLO

`Ports::underlays` selects GNUnet, direct IP, or both. Selecting GNUnet requires
`GnunetPorts`; direct IP uses `ip::Config`. Both share one routing and cache
owner. A raw IP identity prefix is a peer claim, not a CORE authenticated
connection. Native endpoints and pending sends retain their source generation
and completion or retirement facts.

The bounded target table indexes canonical socket endpoints for both families.
Spontaneous endpoint notifications follow generation order, regardless of the
address order. Retirement settles queued sends before dropping the generation.

IPv6 link-local peers use the local zone supplied by the receiving socket.
Admission requires a current interface snapshot with a usable address for that
zone. A scope-free HELLO hint can dial through an explicit link-local bind
whose address and zone remain in that snapshot, or refer to an existing unique
peer endpoint with the same claimed identity, IP and port. A wildcard bind
does not select a zone for a new hint. HELLO URLs omit the zone and contain
each address and port once. Network change hints advance the direct-IP scan;
the standalone service uses native notifications where available, and the
embedded service consumes its node's hints. Both retain a timed scan. A hint
triggers a fresh interface snapshot, which determines whether the address set
changed. A changed local link or failed scan retires scoped endpoint generations
and cancels their unsent datagrams. The native send result is the final local
observation of each datagram.

`ip::Config::packets` caps concurrent receive leases, including packets held by
the caller. The owner allocates a buffer only when a socket reports readability
and retains at most one idle buffer. At the cap it waits until the original
owner regains a lease. Closing the socket releases the idle buffer; held
packets keep their original bytes until released.

The local DHT HELLO combines addresses from the latest PILS announcement
with the IP owner's current local interface URLs. Its original PILS expiration
is preserved. A purpose7 request under that exact PILS identity must
complete and its copied frame must retire before the new set is installed. An
address change during signing retains the original snapshot until that result
retires, then signs the new snapshot; an old signature never authorizes a new
local address revision. A prepared snapshot owns its canonical block buffer;
completion verifies the retained signing region and fills the block header in
that buffer. A successfully prepared replacement withdraws the previous block.
A failed interface scan withdraws the local address set until a fresh scan
and signature complete, even if the refreshed addresses have the same bytes.
The standard HELLO block and DHT message encodings are
used without a new wire field. Selected official signature coverage remains
explicit; the normal profile does not authenticate address bytes.

With CORE alone, DHT serves the current verified PILS observation. Peer sends
write the DHT prefix and canonical block body into the selected carrier's
queue after checking expiration, carrier identity and frame width. Refusal for
queue capacity leaves the peer pending. Cache ingress validates the canonical
block and local peer key independently. Local HELLO URL replies write into
the output frame; an absent or expired announcement yields an empty reply.

This owner never calls PILS FEED: FEED replaces the global address set and can
change the node identity. It never reads a private key or manufactures a
PILS_PEER_ID observation. The upstream IP plugin reports local addresses but
does not currently feed them into PILS; the explicit local HELLO composition
closes that publication gap within the Rust implementation. Source regressions
use cryptographic fixtures and explicitly modeled provider responses; they
do not establish native or official-peer interoperability.
