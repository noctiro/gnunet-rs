# Bounded Resolver daemon core

`no_std` Resolver cache and lookup state machines. Hosts supply storage, time,
DNS effects and connection lifetimes. See the [official source profile](official-profile.json)
for pinned behavior and the [service criteria](api-status.json) for coverage.

The transactional lookup owner uses the official request4/response5 codec.
Datagram mode handles machine files, hosts and dynamic cache, search names,
DNS packet effects, and DNSSTUB identities. Native system mode emits typed
questions and accepts address or reverse results without a separate cache.
Both modes retain their original deadline and scoped cancel identities.

## Caller storage

`owner::Resolver<'a>` borrows `Buffers<'a>` with separate service slots,
cache tables, and payload bytes. `Limits` bounds individual names and
records, and CNAME lookup work. For allocation-free operation, use
`storage::BoundedStorage::fixed` for lookups and ordinary effects,
`cache::CacheBuffers::fixed` for cache tables, and `pool::BlobStorage::fixed` and `pool::ByteStorage::fixed`
for payloads. With the optional `alloc` feature, growable backing borrows a
vector that stays within a caller-specified logical limit.

Use `HostSlot`, `BucketSlot` and `RecordSlot` from `cache` for the cache tables.
Those slots hold generational keys relative to the paired byte pool. A record
returned by lookup carries the original pool identity and refuses access
through a foreign pool or after its objects have been reclaimed.

Datagram starts encode directly into `Buffers::questions`,
separate from cache and reply payloads. Use `QuestionBuffers::fixed` or supply
bounded growable slot and byte backing. `QuestionBuffers::slots_for` allows for
every queued start plus a held lease; `QUERY_BYTES` is the maximum per question.
Smaller budgets can return `Capacity`. Native system DNS can omit this pool.

Create the owner with a nonzero caller epoch. Never reuse an epoch when resetting the same backing. Client, lookup, blob and effect identities include original scope/generation. Epoch, original backing identity and generation checks prevent stale results from binding to later clients or payloads.

`owner.make_scratch(second_buffers)` creates distinct `Scratch<'a>` with the
same logical capacities and no service authority. Transitions that need rollback
copy issued client, lookup, cache and pool slots, live payload bytes, and pending
effects to scratch, then swap storage on success. On error the original owner
is unchanged; scratch may be dirty. Caller clocks, entropy draws and text
conversion are not rolled back. A cache miss without expiry or alias work
reserves its name, packet, lookup and queue slot before publication. An exact
name with no matching record type still updates recency. The owner applies
these updates in original name and search suffix order after admission.

Lookup slots hold separate deadline and creation lists. `next_wakeup` reads
the first deadline directly. Equal deadlines follow creation order even when
an earlier slot is reused. Ticks reserve END and any backend cancellation before
retiring the lookup and releasing its pins. A queued start can free space for
END, which still goes behind existing replies. Ticks and mismatched DNS
transaction IDs leave scratch unchanged.

Cache hits that need neither expiry nor CNAME traversal publish rows and END
as one batch. The owner changes recency after the complete reply fits. If
publication fails, it releases the new payload pins and restores the queue.

Snapshots pack live spans in byte order. The pool also compacts in place when
an allocation needs to reclaim space between live spans. Both operations
preserve object generations and pins. Aggregate exhaustion returns `Capacity`.

The cache visits dynamic buckets from most to least recently used and expires
their records until it reaches a live exact match. It promotes that bucket
even if no record matches the requested type. Each bucket links its own
records newest first and tracks their earliest UTC expiration. A separate
balanced name index folds ASCII case for storage and checks the original
spelling for replies. Its subtree expirations let a fresh cache skip the
recency walk. Hosts aliases stay separate and take precedence.

## Host execution contract

`Evaluation { mono, utc, idna, random, text }` supplies independent monotonic/UTC clocks, an explicit IDNA capability, entropy below the supplied bound, and caller conversion buffers. There is no default ASCII backend. Test-only ASCII capability rejects every non-ASCII input; capability or entropy errors remain explicit and atomic. Parse DNS with `gnunet_dns::Packet`, then feed the record view to `dns_result`; original packet/arena bytes may be reused after success because projected names/RDATA are copied to the pool.

`take_effect()` returns an `EffectTicket`; repeated calls retain the same in-flight effect. `effect(ticket)` borrows an `Output`, `StartQuery`, `CancelQuery`, `DropClient` or `Stop` view. `current_effect()` recovers the ownership ticket after a canceled drive future. Host code must copy an Output into a persistent, genuinely bounded TX queue before `release_effect(ticket)`, end the core borrow, and perform asynchronous writes from that TX owner. If TX admission fails, retain the original ticket and retry; do not discard bytes or manufacture completion. Local release is neither successful OS write nor remote processing acknowledgement.

For `StartQuery`, let DNSSTUB copy the packet and report its `Admission`,
including the evicted token, through `query_admitted`. Use `query_unavailable`
when the transport cannot start the query. Release the ticket after reporting
the outcome. A queued AAAA phase owns a different packet from a held A ticket.
Retiring the lookup or replacing upstreams revokes its affected start tickets
and frees their packets. If the core rejects an admission, the host must cancel
the new token and report any previous token that DNSSTUB already evicted through
`stub_evicted`. Eviction detaches the old lookup from the transport while
keeping its original deadline. Preserve DNSSTUB retries on send errors and
deliver responses with the original lookup and stub generations.

An external DNS transport uses `query_admitted_native(ticket)` and submits
responses with the returned `NativeDnsId`, which identifies the original phase
even when later phases use the same DNS transaction ID.

For `StartSystemQuery`, adopt the original operation with `system_admitted`
before releasing its start ticket. A failed start uses `system_unavailable`
to retire the lookup and its ticket. Submit typed results with
`system_result` after servicing due deadlines. The core queues address
or name responses and the final END as one batch, preserving the original wire
ID. Address bytes fit in the effect slots; variable names use the byte pool.
If the batch does not fit, the original lookup and any held start ticket stay
live for retry.

`disconnect(client)` reserves the client's backend cancellations and payload
releases before it revokes authority. Disconnect and rejection of oversized
requests preserve other clients' queued effects and held tickets. They leave
the cache in place, and emit cancellations in reverse lookup creation order.
Reserved physical closes are leased in queue order and keep their original
client slot until acknowledged or disconnected.

The lookup-sized cancellation lane has capacity independent of ordinary
output. One `tick` processes one earliest lookup. Call it again after draining
effects while the next deadline is due. Cancel effects precede later
admissions. `shutdown()` revokes all logical authority and publishes Stop.
The host then retires its physical resources. `begin_soft_shutdown()` waits
for the final physical client before publishing Stop.

Standalone `cache::Cache` mutations may leave partial changes on error.
For a received packet with room to prepare the new rows alongside the
current cache, the Resolver reserves the reply or AAAA start before it
publishes rows or detaches the selected oldest buckets. It releases only
those buckets' cache pins; previously queued replies keep their own pins.
Preparation failure leaves the original rows, pins and effects unchanged.
For an Any lookup, a first A response with any resource record starts AAAA
under the same lookup and deadline. A response with no records in any
section goes straight to the cache reply. If the final answer must prune
expired rows or follow a CNAME, scratch takes the prepared rows without
repeating conversion. Packet admission also uses scratch when it must
reclaim space before inserting rows.

CNAME targets that need DNS get a fresh deadline. One hop budget applies
to the whole IPC request, including cache hits, A/AAAA exchanges and retries
after an upstream change. A direct answer is valid with no hops left;
following another alias sends END for that request and retires its query.

## Host integration

`verify.py --upstream OFFICIAL_SOURCE --api-build NORMAL_BUILD --output DIR` captures commands, exact nonzero test names, expected compiler error codes, no-default dependency metadata, safe allocation JSON, before/after source hashes and artifact hashes. `tests/ui` independently requires only E0599 for staging authority and E0502 for a view used after release, plus successful controls with the same public types. No missing import/type error counts as a lifetime witness.

The [Resolver host](../../adapters/resolver-std/README.md) supplies startup,
machine files, DNSSTUB, service IPC, clock/entropy/IDNA, timers and cleanup.
The daemon core uses DNSPARSER/DNSSTUB; public FQDN helpers and native name
service calls belong to the client API.

The workspace integration uses relative workspace dependencies and the default
`gnunet::resolver_service` export. The verifier uses the
[repository toolchain](../../rust-toolchain.toml), writes targets and diagnostics
under its output directory, and checks the feature-free production tree and
source anchors in `official-profile.json`.
