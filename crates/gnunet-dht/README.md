# DHT routing and block handling

This crate implements GNUnet R5N routing, purpose-6 path verification, and the
state behind local and peer GET, PUT and RESULT operations. It has no native
I/O. The [DHT service host](../../adapters/dht-std/README.md) connects the
engine to CORE, PILS, NSE, HELLO and the service listeners.

| Selection | Public interface | Dependencies it adds |
| --- | --- | --- |
| Default | [Routing](src/routing.rs), peer Bloom filters and [path verification](src/path.rs) without allocation | SHA-512 and peer EdDSA; no block registry |
| `alloc` | [Local IPC and cache](src/service.rs) and [network state](src/service/network.rs) | BLOCK group operations; the caller supplies `service::Blocks` and `network::NetworkBlocks` |
| `shared-frame` | The same owners can retain shared wire frames across cache, retries and delivery | `alloc` and shared wire storage |
| `builtin-blocks` | [`BuiltinBlocks`](src/service/builtin_blocks.rs) implements both validation interfaces | `alloc` and the [official BLOCK handlers](../gnunet-block/README.md), including HELLO and revocation |

The daemon selects both `shared-frame` and `builtin-blocks`. An application can
retain shared frames while supplying its own validator.

## Routing and verification

Build a `routing::Candidate` once per peer and origin to reuse its routing
key. Supply a `routing::Forwarding` with the current estimate, hop count and
requested replication when planning a send. Each bucket admits peers in order
up to the configured limit. A random walk selects a uniform rank among eligible
peers. A local PUT accepts
replication levels 0–16; larger values cause the service to disconnect that
client before accepting the block. A GET retains the caller's full 32-bit
replication value for monitoring and bounds its forwarding fanout separately.

[Wire codecs](../gnunet-wire/src/official/dht.rs) preserve original request
IDs and hop fields. The 144-byte purpose-6 region binds the purpose header,
expiration, payload hash, predecessor and successor. Incoming verification
checks the actual sender first, then borrows the recorded hops in reverse.
After an earlier authentication failure, the verified suffix keeps the removed
signer's identity as its predecessor. A diagnostic failure alone does not
authorize a suffix. Only a valid signature from the local identity admits a
locally signed hop.

The block provider checks a candidate's type, validity and derived key before
routing. Reply filters operate on validated candidates; a known hash is only
a duplicate hint. HELLO uses the validated peer key for duplicates. Reverse
routes retain the native serialized result filter and its nonce byte order;
unknown filters stay opaque.

## Local clients and cache

Create a `service::Instance` and lend it to `LocalOwner`. Each connection
gets a fresh token. GET, known-result updates and STOP correlate by that token,
the key and all eight request-ID bytes. Closing a publishing client leaves an
already accepted cache entry intact. A local PUT has no storage or replication
acknowledgement.

Cache rows grow with admitted work. A PUT uses the same key range for duplicate
detection and placement, adjusting the insertion point for planned evictions.
The local cache stage of an IPC GET uses the exact query key. Eligible peer
GETs can visit the configured nearest distinct keys in XOR order, with the
freshest expiration first for equal keys.
Both visit rows directly and can stop at a terminal reply. An entry remains
valid at its exact expiration. Cache hits revalidate at lookup time. Expired
entries are reclaimed first under pressure; forwarding can still proceed when
retention fails.
Replication and demultiplexing policy determine whether a peer PUT is eligible
for local storage.

The volatile cache builds a bounded slot heap on demand under pressure. It
ranks live rows by routing proximity, expiration and insertion order. A change
of local identity or an expiry sweep that removes rows discards the index.
If a row may have expired, the heap minimum cannot free the required resource,
or index allocation fails, selection can scan the rows instead. Multi-row
evictions are planned before any payload is released.

The monitor event for a local GET precedes its immediate cache replies. When
an accepted block produces both replies and a block notice,
`LocalOwner::take_output` yields the replies first. Each queued recipient is
charged the full wire length. STOP and disconnect remove pending deliveries
for that connection. After native admission the host owns its FIFO and
partial-write cursor. A shared payload
survives eviction while a queued delivery still holds it. Cache and retry
budgets account for retained capacity, including receive headroom; if only the
payload fits, the engine copies that suffix.

Pending DATACACHE writes can share the routing payload when its full backing
fits the queue budget. If only the visible payload fits, the queue keeps a
compact copy. Fetched batches are also bounded by row, payload and path
budgets. Cancelled requests drop the batch on arrival. The core validates each
retained row before it can answer the original GET or reverse route.

The current local HELLO has its own bounded slot. Only a validated observation
from the local PILS source can replace it, even with an earlier expiration.
Eligible peer HELLO/ANY queries consider it before ordinary cache candidates.
Local clients export the announcement through the separate HELLO IPC request.
Foreign announcements follow cache policy. Expiration or close releases the
local snapshot; a later clock rollback cannot revive it.

## Driving network work

`NetworkOwner` owns the local state and exposes signing and sending as work
for the host. Register each job with its original destination, source and
deadline. For `Work::Sign`, obtain `signing_material` and call `sign_started`
once the signer accepts it. For `Work::Send`, borrow the `PeerFrame` wire parts
and report admission to the original connection. Admission transfers the
frame to that FIFO; it does not establish peer receipt.

Drive `tick` with the source clock. Repeated reverse routes keep their
original deadline; a full table evicts the oldest admission. A GET retry waits
only for that query's jobs. A PUT waits for its previous attempt, including
issued signing work. Its first FIFO admission retires the retry intent;
other jobs retain their deadlines. On source loss or stop, drive
`Work::Retire` and retain outstanding signer state until retirement completes.

## Checks and examples

```sh
cargo test --locked -p gnunet-dht
cargo test --locked -p gnunet-dht --features alloc --test opaque_local_put
cargo test --locked -p gnunet-dht --all-features
```

The [routing tests](tests/routing.rs) exercise candidate selection. The
[reference vectors](tests/fixtures/normal-c) cover the C wire and path
primitives; [retry](tests/retries.rs) and [reverse-route](tests/reverse_routes.rs)
tests exercise the service lifecycle.
