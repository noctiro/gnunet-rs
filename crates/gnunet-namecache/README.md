# Official NAMECACHE wire and ciphertext cache

This is an independent NAMECACHE component for GNUnet v0.29.1 pinned revision
`346358e26d4dcc2dc4f51bef5d52dca29c7d8165`. It implements the six active
messages and a bounded volatile encrypted-block cache. It has no GNS resolver,
zone-secret manager, record decryption, host recovery, DHT or native process.

The core uses `gnunet_gnscrypto::Block` for public block decoding, query,
expiration and zone-bound verification. Native hosting and persistence belong
to the [NAMECACHE adapter](../../adapters/namecache-std/README.md).

## Wire format

| Active message | Number | Exact fields after normal BE16 size/type header |
| --- | --- | --- |
| LOOKUP_BLOCK |431| BE32 original request id,64 query bytes |
| LOOKUP_BLOCK_RESPONSE |432| BE32 id, BE64 expiration, whole encrypted block |
| BLOCK_CACHE |433| BE32 id, BE64 outer expiration, whole encrypted block |
| BLOCK_CACHE_RESPONSE |434| BE32 id, signed BE32 operation result |
| BLOCK_DELETE |1850| BE32 id,64 query bytes |
| BLOCK_DELETE_RESPONSE |1851| BE32 id, signed BE32 operation result |

LOOKUP/DELETE requests are72 bytes, block prefixes16, result frames12. A lookup
miss is expiration0 with canonical empty body. The reference client ignores any
tail accompanying expiration0; the codec preserves that original body, and
`verify_lookup` follows the zero sentinel. A hit is one response, with no DONE. The official CACHE producer leaves outer expiration0, and the service ignores
that field: storage derives query and expiry from the enclosed block. There is
no wire cancel, initialization, success ACK beyond the two result frames,
or request replay instruction. Result values are signed and unknown values are
preserved. GNUNET_SYSERR=-1, GNUNET_NO=0, GNUNET_OK=GNUNET_YES=1.

Wire framing accepts the BE16 frame boundary (maximum enclosed block
65519 bytes). The public C API declares a63KiB maximum value; `Limits::default`
uses that value for cache admission. The live C MQ producer does not separately
enforce that declaration, so a caller can explicitly configure the core up to
the wire limit without introducing a different encoding. All length and
capacity checks precede writes in the wire encoder; decoding never dereferences
an unvalidated C block structure.

## Verification

The default feature set is allocation-free. `verify_lookup` checks only public
material: exact block structure, original query equality, equal inner/outer
expiration and the official carried-key signature. Expiration0 remains a miss. `Block::verify_signature` factors the existing signature verifier into a public
entry point corresponding to `GNUNET_GNSRECORD_block_verify`; it does not assert
that a carried key is authorized for a zone/name. The old `verify_for` continues
to check its original zone/name binding before calling the same signature code. No plaintext is decrypted by the cache or native-client validation entry point.

## Cache operations

The default `fixed::Cache` borrows independently sized `fixed::Slot`
buffers. It selects the smallest eligible slot, preserves existing entries
when capacity is exhausted, and serves lookups against explicit qualified
UTC. The host can borrow retained ciphertexts for a shutdown snapshot.

The `alloc` feature provides a mutable `Cache` with allocation-free binary-search
lookups. The index starts empty, grows as queries arrive, and releases capacity
after sustained deletions. Moving index entries leaves ciphertext buffers in
place. The index and ciphertext capacities share `Limits.bytes`, with separate
ceilings for the query count and each block's size. Failed admission preserves
the cache.

The official SQL backends delete versions with expiration less than or equal to
the incoming block, then insert it, and select the greatest expiration on lookup. The Rust core retains only that greatest version. A newer version cannot be
replaced by an older expiry; equal expiry uses the new bytes, and exact duplicates
need no new allocation. Lower-expiry rows cannot become valid after the greatest
version has expired, so retaining them would only waste bounded cache space. Deletion actually removes the query and reports its presence/absence.

## Expiry and retention

Expiration is explicit, using the exact SQL predicate `expiration < now`; equality
stays valid. The native SQLite implementation schedules cleanup hourly during
cache calls; PostgreSQL cleans on each cache call. Their raw lookup has no
expiration predicate and can return a block awaiting cleanup. The allocated
cache exposes the same raw lookup and leaves cleanup scheduling to its host.
Hosts with persistent storage can use `expire_batch` to commit a bounded set of
expired keys before removing the corresponding rows from memory.
The fixed cache filters each lookup using supplied UTC. UINT64_MAX remains
the official never value for a block.

As in the service/database boundary, insertion parses structure and derives
the query/expiry, but treats ciphertext as opaque and does not prove signatures. Native clients check public signatures before accepting results. `handle` replies
only after the in-memory mutation finishes; resource rejection maps to
SYSERR, deletion absence to NO, and a hit contains stored
bytes. Malformed block input is returned to the original native owner.
`apply` also reports the actual changed query so a host can persist the matching
state. Duplicate and older stores acknowledge the retained value without
reporting a change. These results describe in-memory storage.

A validated replacement reuses the existing allocation when it fits and the cache
holds it exclusively. With `alloc` and `shared-frame`, `lookup_frame` lets a host
retain the original bytes beyond the lifetime of the entry. A replacement of
a shared block prepares independent storage before changing the entry, so
allocation failure preserves the old block and queued replies keep their bytes.
The cache accounts for its retained buffers and index; the host bounds its own
retained replies separately.
