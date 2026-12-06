# REVOCATION service runtime

`gnunet-revocation-host` serves REVOCATION IPC and replicates durable facts over
the shared CORE and SETU clients. It uses one verification worker and one
snapshot worker. `gnunet-revocation` owns the certificate and proof-of-work
rules; the network owner uses `gnunet-hash` for the SETU application ID and peer
ordering.

`Server::open` opens the marked REVOCATION snapshot and starts recovery using
the supplied CORE and SETU sources, shared clock, service policy and limits.
`Server::recover` accepts an already opened store and its recovery receipt.
`Server::admit` takes an accepted connection; `poll` and `drive` accept
canonical listeners. `shutdown` closes application, CORE and SETU streams,
settles the original admitted file job and joins the verification and snapshot
workers. It returns the service error, independent cleanup results and counters.

`embedded::serve_embedded` binds one owner-only listener and uses the node's
CORE and SETU sockets in the same private directory. It reports local readiness
after recovering the committed inventory off the reactor. Keep the future live
after requesting stop so it can settle recovery and retire the original listener
and workers.

An unknown certificate is checked in the CPU worker under its original logical
deadline and native hard bound. The worker validates the signature and nonce
order before allocating 1 MiB of scratch for the first work hash. Later checks
reuse that allocation. Cancellation, clock errors and the original deadlines
are checked between hashes. An individual hash or filesystem call must finish
before its worker can join. A `CheckedCertificate` comes from live verification.

Only a matching original snapshot-worker `Committed` receipt advances the live inventory and permits a new REVOKE0 response. Local IPC writing, CORE payload completion, SETU CREATE/ADD/CANCEL writes, or a queued file job are not durable acceptance. Invalid signature/work/lifetime drops the original application MQ as pinned C does; a known nonpublication store failure produces REVOKE1 when its original MQ is still live. Uncertain publication latches admission and physically closes MQs without false success/failure. An admitted disk transaction may complete after its requesting MQ expires or closes; its result is retained and never replayed.

The private `GNRVDB01` image stores each complete 372-byte public certificate and
its original admission time, score and policy in the [shared snapshot store](../snapshot-std/README.md).
Recovery adopts the validated bytes and builds a sorted index of 32-bit append
ordinals. The index supports binary lookup; replication borrows proofs in their
original append order. Both allocations grow with actual facts, up to the
configured capacity. The disk worker streams one prepared row append. The
inventory and its index change only after the original commit receipt, so CORE
and SETU cursors keep their meaning. Default capacity is 8,192 facts in a 4 MiB
snapshot budget.

Restored facts represent durable knowledge. Accepted keys stay revoked after
the original admission expires. A duplicate REVOKE for a known key returns 0;
new keys require verification against the current policy and time. Recovery
requires the marked namespace and refuses duplicate keys and malformed rows.

New durable public inventory drives full380-byte CORE REVOKE flood messages to announced peers, and type12 SETU elements under SHA512(`revocation-set-union-application-id`, no NUL). Appending knowledge advances a peer cursor only after the original full CORE payload write; that write proves no remote delivery. Reconnection begins a distinct knowledge intent from durable inventory, after original CORE sends/notices retire. No application mutation is replayed. The initial initiator comparison uses explicit native word order matching pinned C's reverse32-bit `GNUNET_CRYPTO_hash_cmp` profile. Two bounded union slots per peer also accept simultaneous operations. Periodic new reconciliations recover missed unadmitted candidates.

SETU sets and listeners own separate MQs. A lost set is physically closed and its original local debts consumed before a fresh allocation reconstructs elements from durable inventory. An expired listener closes its original suggestions before a fresh listener allocation. No incoming ID is rebound. Each operation and partial send has an original hard deadline and bounded retirement grace; delayed polling cannot renew hard+grace. CREATE/ADD are local writes only; union DONE/FAILURE come only from result statuses. Every returned element must be kind12 with a full valid REVOKE frame before candidate admission. Full snapshot rebuild precedes outgoing/incoming reconciliation. Original source epochs/operation IDs remain on candidates and diagnostics.

The network candidate FIFO grows on demand up to its configured limit (64 by
default). Queued candidates keep their original deadlines. A capacity refusal
increments the drop counter; later reconciliation can offer the missing fact
again. The IPC table polls only ready connections. It orders logical and native
deadlines independently, so a clock adjustment cannot renew a native bound.
A complete request waiting for the verifier remains on its original connection
and resumes when work can be admitted. A reused slot cannot receive a previous
client's reply. A remote peer row remains live while it owns a CORE connection,
a flood send, or a SETU operation.

Pinned C has externally relevant defects that are not copied into private Rust storage: `publicize_rm` persists only the8-byte header then recovery reads a proof beyond it, and its SETU consumer expects8 bytes although its producer adds the full message. Rust persists/consumes the complete original certificate. The official IPC/flood/SETU formats are retained; C's private corrupted storage format is not a compatibility requirement.

Diagnostic counters are available locally. C-database migration is not supported.

Central integration adds `Loaded::created_directory()` from the directory-creation result. Fresh inventory is actually committed as an empty canonical image before the owner is published; a previously marked directory with no canonical image fails closed. The CORE native class representation is supplied with `Sources::core_order`.
