# GNUnet scalarproduct default ECC core

`gnunet-scalarproduct` is a no_std core behind the explicit `alloc` feature. It implements Edwards25519 Alice blinding, Bob aggregation, unblinding and
incremental bounded discrete logarithms using the existing Dalek/crypto crates. It contains no FFI, socket, entropy fallback, task, persistence or native worker.

## Public interface

Use an explicit HashOrder matching the peer C ABI. The official hash comparator
compares native u32 words from the end; raw-byte ordering is different. Vector
admission rejects duplicate keys even if one value is zero, retains the all-zero
key, excludes zero coefficients from SETI, then seals the matched vector
on SETI DONE. Rust accepts signed `MIN`; the pinned C call sites assert on it.

The Computation owner keeps one immutable original native effect. Admit before
native I/O and complete only the original whole-write or physical-close
receipt. No local write proves remote liveness, processing, or Alice's result. Bind the original local CADET channel before completing Connect as Written. Original Delivery, SETI operation, epoch/channel and cancellation ownership do
not migrate to a new source. Failed unfinished setup must physically retire its
locally-created native resources before its terminal Unsent/Lost receipt. On
failure/cancel the host stops old I/O, retires any admitted action and drains
cleanup; effect=None alone never means stopped. The host retains original
native causes and original hard/cancellation bounds independently.

## Limits

Default outgoing chunk size is 128 pairs, within CADET capacity (1005
pairs). The fixed C Alice capacity macro divides by one point although the
producer sends two points; this core does not repeat that oversized-frame bug. All dynamic memory uses fallible reservation and charges Vec capacity;
source ownership/capacity accounting is not an RSS or measured performance
claim. The DLOG default is inclusive +/-1048576 with memory 1024. Construction,
heap ordering and searching advance in explicit finite work units. There is no
unbounded scan. The search is variable-time. The core erases owned secrets,
partial entropy and coefficient storage.

Only original SETI DONE over the sealed empty matched vector establishes
successful empty-intersection completion. Alice returns the exact mathematical
zero as normal IPC649 status2/range0/product_length0; the official C client
initializes an MPI zero for that response. Bob returns status2 with no product,
preserving the responder role. No identity point, peer frame, DLOG result or
peer/write ACK is synthesized. Local ClientResult still requires its original
whole write, and all original SETI/channel/port cleanup debt remains due. Foreign/early DONE, source loss before DONE, cancellation and deadlines retain
their failure paths. A post-DONE physical source retirement may preserve the
already established zero through the existing local-work API and keeps its
independent cleanup cause.

The pinned C ECC peers can fail on an empty intersection: Alice sends no
cryptodata and Bob's DONE branch compares the local client count. C's public
client can still decode the ordinary zero response. The C peer also rejects an
identity G aggregate in scalar multiplication; an identity H column uses
addition and does not hit that failure. Rust processes both identity columns
through the ordinary multipart computation and keeps the official point and
MPI result encodings. Bob completes on its final local aggregate write.

See the [service guide](../../apps/gnunet-service-scalarproduct/README.md) for
the installed ECC and Paillier entry points.

A multi-message CADET outer packet remains owned by the host through every
inner message. Completion::Processed is legal only for ReceiveDone and records
local processing of a non-final inner message, never a wire ACK/write. The host
retains the original outer Delivery and byte offset; only after the final inner
message does SDK.receive_done run and its whole native write complete
the final action as Written. Cancellation physically closes that original input.

After SETI Done and complete owned final Bob payload, Alice's remaining
bounded DLOG is local work. `can_finish_locally` is only a core data-readiness
fact; it does not validate an outer CADET tail or close anything. After the host
validates that complete original tail, physically retires the original peer IO
and preserves each original write/input receipt, `retire_peer_for_local_work`
may keep that local work under the original hard/cancel bounds. It also covers
the same final input's pending ACK/result tail and Bob's last-written
aggregate. A pending final ReceiveDone accepts only its exact original actual
Written/Lost/Unsent receipt; Processed/Retired cannot fake a final ACK. A retired
input never causes a later old-source ACK. Source causes remain independent of
the mathematical result. Missing inputs, incomplete aggregates, unknown
last writes, failed SETI and cancellation keep their ordinary failure behavior.
The [native host](../../adapters/scalarproduct-std/README.md) owns outer-tail
validation and physical retirement.
