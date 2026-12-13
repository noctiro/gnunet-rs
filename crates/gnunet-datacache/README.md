# Local DATACACHE library

Bounded transient storage for the GNUnet v0.29.1 DATACACHE API (revision
`346358e26d4dcc2dc4f51bef5d52dca29c7d8165`). Dropping the memory backend
discards its content.

## Public interface

The default noalloc API defines borrowed Block/PathElement metadata, a compile-time
replaceable Storage trait and Cache<S> facade. It uses existing absolute-microsecond
and Error types. A caller can supply fixed-storage or other Rust backends;
there is no dynamic C ABI or SQL layout requirement. Storage operations return
results, and read/storage failure cannot be silently converted to zero
matches, a duplicate, or success. The explicit alloc feature supplies Memory.

Active functionality includes put, exact get with typed/ANY matching,
count-only and early-abort visitation, bounded get_closest, explicit expiration,
quota eviction, clear and ownership-based destruction. Payload, type, route flags,
truncation peer and every public path signature/predecessor field are retained
exactly; this cache neither authenticates nor interprets them. Block Debug omits
payload, paths and key bytes. There is no hidden crypto hash or random entropy.

Same key/type/payload is a duplicate as in the heap implementation. Duplicate
returns equivalent GNUNET_NO0 and retains the maximum expiration together with
one complete caller-supplied path/truncation/options context. A valid duplicate
with an earlier expiration preserves the entire existing context without a new
path allocation or eviction. Equal or later expiration adopts the incoming
context and reuses its payload and an already sufficient path buffer. Purpose-6
DHT path signatures bind expiration, so an old expiration cannot be combined with
a path supplied for another expiration, as the C heap does. A duplicate keeps
the original proximity hint. A new entry returns the equivalent of `GNUNET_OK`
(1). Oversize, expired or resource-exceeding entries fail. An expiration equal
to `now` is still valid.

Exact lookup returns unexpired values with freshest expiration first. Numeric
unknown block types and route bits are preserved; block type0 is ANY for queries. Results borrow one immutable storage owner, so safe Rust cannot mutate that owner
while a result or its iterator remains borrowed. Counts preserve backend errors;
a visitation count includes the item on which the callback requests a stop.

The public closest-query documentation describes numerically close circular
successors and asks for num_results. Memory uses portable lexicographic64-byte
key order (as the SQL BLOB keys), starts at key>=target, wraps once and returns at
most the requested number of unexpired typed results. Equal-key values
are freshest first, and no entry repeats on wrapping. A limit0 query is empty. This is a local ring scan, not an XOR-routing or network-replication operation.

The public C header describes N circular successors. Its plugin header and
SQLite implementation describe a two-sided lookup instead, and the C heap may
overrun its N-entry array. Rust follows the public contract using portable key
order.

## Limits

Memory reserves and charges the full capacity of the value slots and three
index arrays at construction. It initializes slots and key directory entries
on first use, reusing vacant slots before extending either array. The directory
stores sorted live entries followed by reusable slots. Clearing releases payloads
and paths but keeps the metadata reservation. Query startup is logarithmic;
clockwise scans borrow the two halves of the directory and wrap at most once.
Equal-expiration duplicates replace path context without moving any indexes.

The other two arrays track the earliest expiration and lowest quota priority
in minimum trees. Each eviction checks the caller's current time, even if it
moved backwards. Expired values go first in expiration order, then current
values by proximity hint and expiration. Original insertion order breaks ties.
A single victim is available at a tree root. Updating a slot changes at most
one path per tree, but the key directory can still move a linear number of
indexes, never payloads or paths. For a batch or a protected duplicate, the
cache reuses the expiration index to partition candidates by priority. At each
median it counts the bytes releasable by earlier victims, excluding the
protected slot. This selects the cutoff in linear time without sorting the
whole cache or removing any value before admission succeeds.

Quota includes capacities of every fixed metadata vector, payload buffer
and typed path buffer. This fixes the C plugins' omitted path-memory charge. Value size, path length and live value count have independent explicit limits;
no u16 IPC restriction is imposed on this local API. All fallible admission work
and victim selection precede effects. An oversized single item is rejected
before eviction, fixing the C insertion/quota assertion failure. A successful
admission may actually evict other values and returns their count.

The quota covers retained cache allocations, excluding allocator headers and
bounded selection stack. Atomic admission can temporarily hold one candidate's
new payload/path before old victims are removed; that candidate is separately
bounded by the same payload allowance. Common duplicate payload and sufficient
path storage need no second allocation.
