# DHT/R5N foundation

`gnunet-dht` is a Rust protocol core with empty default features, no host/runtime/facade dependency, and no GNUnet C backend. Default builds expose allocation-free official peer Bloom/XOR/R5N forwarding plans and purpose6 signed-path verification. The optional `alloc` feature exposes the bounded local IPC/cache owner, the original-source network business owner and existing Rust BLOCK/HELLO validation adapter. Memory limits are explicit. The default bucket eligibility is a caller policy (the source fallback is eight, while shipped `dht.conf.in` configures four); the planner does not authenticate candidate identities.

Create each routing candidate with `routing::Candidate::new(origin, &identity)`
and reuse it across plans. The candidate retains its routing key. When several
peers are eligible, a random walk chooses a uniform rank among them.

## Public interface

`network::NetworkOwner` linearly owns the same local cache/IPC owner and processes official peer GET/PUT/RESULT frames, R5N forwarding, bounded original-peer reverse routes, native-format BLOCK result groups and original local-query retries. It verifies tracked incoming paths and exposes exact purpose6 signing work; only a signature from the same local public key enables that original frame for native admission. Issued signing jobs retain retirement tombstones after source loss or Stop. A native admission receipt transfers the same frame to its original physical owner and is never described as a write, replication or storage ACK.

The core composes with normal CORE/PILS/NSE/HELLO providers and SERVICE listeners in `adapters/dht-std`; the adapter's selected native profiles have passed static compilation. Full native DHT and mixed-node interoperability remain unverified. The local cache is bounded and volatile. There is no fabricated PUT acknowledgement or guarantee of replication, durability or application delivery. Official registry TODO152 remains unsupported. Empty159 means an absent self HELLO. The adapter validates offered HELLO metadata before discovery/address hints; a hint does not prove a connection. A local PUT cannot invent TRUNCATED predecessor metadata, since that request has no path/boundary field.

Create caller-owned `service::Instance` storage before `LocalOwner`. Its exclusive borrow and private brand bind client/query tokens to that instance. Every physical reconnect receives a fresh client token. GET correlation retains original client, key and all eight copied request-ID bytes, including an all-zero ID; STOP/known updates do not cross client boundaries. Closing a publisher does not undo an accepted cache entry.

`LocalOwner::take_output` hands off the next group of original recipients. Local GET replies and the monitor notice from the same block share one payload. Each reply has an official prefix for its original query; matching monitors share the notice prefix. Replies precede the notice. `Output::deliveries` lends each recipient's exact wire slices, and budgets charge the full wire size per recipient. GET STOP, MONITOR STOP and disconnect remove their matching recipients still awaiting admission. The host preserves the FIFO and partial write cursor of each connection after admission.

Query, monitor, output and retry tables grow with admitted work. Configured
frame and byte limits still apply to every original recipient. Admissions
reserve space before publishing query updates, output or transferred input,
and oversized tables can release storage after their original work drains.

The native host enables `shared-frame` so independent cache hits can reuse a
large block's allocation. A queued reply keeps the bytes alive after cache
expiry or eviction. Each reply still consumes its full wire quota; shared
receive headroom is bounded by the local PUT header. The `alloc` profile works
without pointer atomics and uses contiguous cache replies.

`NetworkOwner::take_local_output` exposes that FIFO. `take_ready_monitor` separately returns peer GET and PUT observations after their forwarding disposition is known. Neither handoff confirms client receipt.

BLOCK validation checks concrete type, validity/expiry and any derived-key association. Query/reply classification and resource refusal are separate from structural decoding. Known payload hashes only filter results. Duplicate local GETs are idempotent only for identical parameters; conflicts are refused. Multi-client result/monitor staging preflights the whole transition before committing cache/seen/completion state. Approximate cache lookup considers at most the configured nearest distinct key set (default four, required nonzero), and filtering does not expand that set. Caller-driven `tick` removes expired cache entries; absolute expiration equal to the current time is still valid.

Network codecs live in `gnunet-wire::official::dht`, including borrowed IPC and the exact CORE158 wrapper. No codec grants peer authentication, BLOCK validity or callback authority. Public uint32 local fields remain uint32 and original request IDs are opaque bytes. Route paths record signature64 + signer32, as the official verifier uses them, with separate last-sender signature. Purpose6 binds exact144 bytes: purpose header, network-order absolute expiration, SHA512(payload), predecessor and successor. Verified signatures do not by themselves establish a current underlay session. Invalid-prefix salvage is explicit, carries the removed signer's identity as truncation boundary, and requires suffix re-verification.

Private forwarding interfaces preserve a received peer's full u16 replication field. Local origination retains its original u32 intent and applies the existing bounded wire policy explicitly; routing fanout is bounded separately. Unmatched RESULTs retain independent monitor observation without cache or query effects. Typed installed/opaque outcomes let the host consider valid HELLO discovery before the pending-query gate without trusting opaque bytes. Valid HELLO PUT reaches the same discovery path.

The network owner records the first admitted peers in each XOR bucket in a
bitmap. Forwarding and closest-node selection apply visited filtering to those
peers in original admission order. Disconnects and local identity changes
recompute the eligible set.

## Checks and examples

Tests cover original operation/cancellation/reconnect, duplicates, atomic refusal, BLOCK validation/HELLO scratch errors, wire limits, Bloom bit order, bucket limits, random/greedy routing, TTL/replication, and path tampering. `tests/fixtures/normal-c` contains independently generated unchanged normal-C primitive/declaration vectors and one exact extracted original path-verifier test. That evidence is not C DHT service, native IPC or multi-hop interoperability credit. The full external DHT/R5N target remains pending after this foundation.

Native callers must enforce the original finite `Work::Sign`/`Work::Send` target and original source identity before each native effect. After selecting the original carrier, obtain the purpose-6 bytes with `NetworkOwner::signing_material` and call `sign_started` only after the signer admits them. Drive provider retirement after `Work::Retire` and retain the native FIFO and partial writes after `admitted`. Call `tick` with the source time before ordinary work; `close`/`retired` preserve clock-free cleanup. Local Stop cancels only its original query and unadmitted retry work.

The reverse-route key index visits only matching routes and preserves their
admission order. A repeated request keeps its original deadline, and a full
table evicts the oldest admission.

The cache allocates rows as needed up to the configured record limit. A compact
key index serves exact lookups and visits approximate candidates in XOR order.
Equal-key results offer the freshest expiration first. Expiration checks skip
the table until an entry can be due.

The cache charges retained payload and signed-path allocation capacities to their
separate quotas. Validated PUTs are eligible for local storage at the closest
node or with the official demultiplex-everywhere option. Under pressure, expired
entries that can free the exceeded quota are reclaimed first. Proximity buckets
and expiration rank live values. Delivery borrows the verified payload and paths
from the original frame. Extending a duplicate's expiration retains its existing
payload and replaces its path context. Forwarding can
proceed when retention fails. If a nonterminal cache reply would exhaust
forwarding capacity, the peer GET uses its original result filter and capacity
for forwarding.

PUT forwarding checks the whole fanout before allocating its wire prefixes.
For incoming tracked PUTs and RESULTs, the digest from path verification is
reused for forwarding, result filtering and cache admission. When appending the
sender, the unchanged path segment stays borrowed.
A local PUT reserves its intent and stages local delivery and forwarding before
retaining the block. `NetworkOwner::ingest_client_frame` can take the original
receive allocation after admission. Quotas include the hidden IPC header and
any receive headroom. When only the payload fits, the owner copies that suffix.
A new PUT or RESULT can reuse one payload allocation for cache storage, local
PUT retries and forwarding. Replies from the cache or the current self
announcement keep their original payload alive after eviction or replacement.
Cache and intent quotas each charge retained payload capacity independently.
Each peer job keeps its own destination, deadline and completion. One forwarded
GET retains a single encoded frame across its jobs. An untracked PUT shares its
prefix across recipients; a recorded PUT or RESULT retains the prefix with its
own route signature. Every job charges its complete wire length to the output
budget. A resource error commits no partial cache, group or seen transition.

Pending jobs delay only the local GET they belong to. When several GETs can
retry, the owner picks the earliest admitted query and uses its current known
hashes to build the result filter.

A local PUT waits for the jobs in its last attempt, including any issued
signature still awaiting completion. The first native FIFO admission retires
the intent and leaves its remaining jobs with their existing deadlines. A PUT
retry can begin only before the intent's original retention deadline.

Reverse routes keep builtin result filters in their native serialized form.
Forwarding borrows those bytes directly. The BLOCK context sets the nonce byte
order. Unknown filter bytes remain opaque; exact seen hashes stay local.
For installed types, `NetworkBlocks::validate_derived` resolves the key and
validates the payload before routing. Builtin HELLO validation checks the
signature and signed expiration once per operation. Reply filters receive the
validated peer key, so a different HELLO from the same peer still matches the
same Bloom entry. Cache reads revalidate using their own operation time.

`Work::Send` borrows a `PeerFrame`, which exposes the frame's wire parts for
direct encoding into the destination buffer. Eviction, intent retirement and job
retirement each release only their own interest in the payload.

`jobs()` borrows existing job capabilities and bounds without cloning frames. Hosts register each new job once using the time anchor captured before processing the request, preserving hard deadlines across later clock changes.

The local peer's validated public HELLO occupies one dedicated payload,
separate from ordinary volatile cache records/bytes. Normal PILS observations
reach it directly from the original PILS signer through `local_hello_work` and
`observe_local_hello`; an local source observation replaces that original snapshot only after local
query/monitor preparation succeeds, even when its expiration is equal or shorter. Expiration is never used as an announcement version. The native PILS pending
path precedes foreign cache candidates and address hints; generic remote
observations cannot change this slot. Foreign announcements retain their existing
cache policy. Peer HELLO/ANY GETs at the normal local/closest branch offer this
announcement before the nearest cache-key subset, using the original BLOCK
group, Bloom filter, requested query hash and bounded RESULT/signing path. A
cache-full condition cannot hide the current self announcement. Existing local
GETs retain access to it through the same delivery/key gates.

`service::Snapshot::own_hello_bytes` reports its retained allocation capacity;
`service::Limits::block_bytes` bounds that one capacity independently of cache
quota. One additional bounded transient payload copy stages an update atomically. Expiration and close release the snapshot; later clock rollback cannot revive
it. No current announcement, invalid validation, query/filter/resource refusal,
prepared RESULT or native handoff is turned into a HELLO or remote receipt.
