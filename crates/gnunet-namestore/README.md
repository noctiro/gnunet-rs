# NAMESTORE protocol core

Independent Rust NAMESTORE policy and state machines for the pinned official
GNUnet reference. The default build has no allocator, filesystem, tasks or clock. Labels use case-preserving Unicode18 NFC, reject dot/NUL and permit at most255
UTF-8 bytes. Caller-owned buffers hold normalized records and sorting indices.

## Public interface

Record policy handles private/maintenance filtering, critical record types,
exclusive delegations, relative/shadow expiry, apex nickname metadata and deletion
tombstones protecting the previous public expiry. Non-apex nicknames are
removed before validating a replacement set. Lookup normalization still validates
all retained records. The caller supplies the source time and record semantics.

Authoritative set constraints share the allocation-free GNS record policy:
supplemental records do not conflict with a primary delegation or redirection,
same-type SHADOW delegation/REDIRECT values may accompany one active value,
and GNS2DNS admits supported DNS connection-security records. These legal sets
survive NAMESTORE's appended supplemental NICK and ordinary ZONEMASTER's second
normalization. Multiple active delegation/REDIRECT values remain refused. Record-derived block expiry follows LSD0001/RFC9498 section6.3 (greatest lifetime
per type, then minimum across types), retaining the explicit tombstone floor. Strictly increasing expirations across previously sealed blocks require a
separate durable publication authority; a record-derived value is not one.

The default `fixed` API uses a caller-owned `Inventory`, `StoreScratch`
and `ReadScratch`. Choose the per-row byte capacity and the sort offset
capacity independently. Store and read operations serialize selected records
directly into their destination, without fixed descriptor tables on the stack.
A STORE stages only the changed label rows. Its publisher
borrows the complete after-image and confirms durable state before the
owner changes its inventory. An editor-only change borrows unchanged
record bodies and preserves the original serials. The host selects a
rendering buffer large enough for stored records plus a supplemental
nickname.

The `alloc` feature adds a bounded immutable authority inventory, staged provider
transactions, lookup/reverse lookup, advisory edit hints, snapshot iteration and
credited monitors. The edit response retains the live apex nickname and its
original flags and expiration. Opaque zone owners and record/hint bytes are
zeroized and have redacted formatting. Snapshots and committed changes share retained references
under one aggregate budget; no secret-derived key hash is used as an identifier.

A prepared transaction is not a successful write. Only the original provider's
commit can publish its after-image and response. Known abort and unknown
outcome remain distinct; unknown outcome permanently stops that core source. `single_tx` applies to one complete Store frame. Non-atomic validation errors can
commit a valid prefix; atomic validation failures publish nothing.

The allocated core retains private withdrawal deadlines separately from
record sets. Once the supplied time passes both the deadline and any retained
tombstone's expiry, the core can stage bounded removal for a row with no
records or hint to preserve. A committed removal releases row capacity and
advances the monitor revision without emitting a record.

Iterators and monitors retain original source/cursor/write identities. NEXT
supplies credit, SYNC consumes none, and queued/written/remote processing are
separate facts. A stopped stream retains already queued debt until whole
write completion or physical source loss.

Enable `gnunet-wire/namestore` to use the `gnunet_wire::official::namestore`
codecs. Native clients live in `gnunet-namestore-client-host`. The core does
not persist records or start a service. The `gnunet-namestore-host` adapter owns
native service and storage integration; official C interoperability qualification
remains open.

Allocated snapshots keep durable rows in serial order and index both labels
and serial positions by zone. An incoming private key is compared against one
owner per zone. Label lookups use binary search. Scoped iteration and initial
monitor reads visit only the selected zone, and reverse lookup stops at the
first matching serial. All-zone streams use the durable order directly. Each
cursor borrows its order from its retained snapshot without copying the index.
Monitor changes refer to rows in their original snapshots.

Fixed and allocated reads apply the same record selection rules. Allocated
reads borrow record descriptors and retain the original body when the selected
records already match the canonical reply. Changed replies encode directly
into their own zeroizing body.

STORE stages the touched labels, shares unchanged payloads, and builds new row
metadata and a compact index. Hint edits share the existing index. STORE derives
the previous public expiry directly from stored records and reuses normalization
scratch across the batch. Budgets charge each retained logical image, including
shared allocation headers and index capacity. With pointer atomics, a `Snapshot`
reference carries its retention credit to the disk worker; allocated targets
without pointer atomics use local reference counting. Native persistence writes
the whole snapshot.
