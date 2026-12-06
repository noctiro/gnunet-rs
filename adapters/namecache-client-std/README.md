# Official caller-driven NAMECACHE client

`gnunet-namecache-client-host` implements the active v0.29.1 local NAMECACHE API
on shared CLIENT endpoint selection, the caller's canonical RuntimeClock and
retained Framed I/O. Construction sets finite limits and subscribes to the clock;
it does not open a socket, Resolver, key file, network search, thread or task.

## Operations and validation

`Client::lookup(query, until)`, `cache(block, until)` and `delete(query, until)`
produce the LOOKUP_BLOCK, BLOCK_CACHE and BLOCK_DELETE requests. Every
response is matched to its original BE32 RID, operation kind, actually
attached source epoch and complete original request write. Native Queued,
positive-byte Activity, whole Written and Completed are separate events. No private INIT, ACK, CANCEL, request identifier or extra stream terminator is
added. Unknown/canceled/duplicate RIDs are consumed and ignored as in the C API.

A lookup with outer expiration0 is the official actual-miss sentinel, including
when it carries an ignored tail. This is separate from timeout, EOF, resource
failure, malformed data and signature failure. A nonzero-expiration response is
accepted only after the client validates:

- the complete encrypted block framing and official carried-key signature;
- the exact original query against the block's derived public-key hash;
- signed inner expiration equal to the original response expiration.

The returned `Block` takes the receive allocation when transferable and copies
only the ciphertext otherwise. `Block::query` derives the authenticated query
on demand and returns it by value as a `Result`. `Block::into_signed` transfers
its ciphertext and signature proof together. The consumer still checks zone/name
authority and current-time expiry before opening records.

`cache` and `cache_shared` check the complete block signature before submission.
`cache_signed` accepts a `SignedFrame` whose immutable ciphertext has already
passed that check. The shared APIs can send the official CACHE prefix and
existing ciphertext allocation as one frame. The outer expiration is zero, as in the C producer;
the service obtains expiry from the block. Cache and delete preserve the
original signed 32-bit result. A local write does not establish service success
or durable storage.

## Bounded ownership and cancellation

One caller-owned `Instance` supports multiple dynamic clients without leaked
storage or a per-operation lifetime borrow of a mutable registry. Native epoch
and operation tokens use checked unique local allocation IDs and exact owner
identity; they never enter wire. Official RIDs start at0 and increase without
reuse across this client's replacement MQs. After UINT32_MAX, new admissions
return Overflow; live originals still drain and an explicit new Client can use a
new source/owner. No delayed reply can become a new operation by slot reuse.

Each operation has an original finite absolute response deadline in the shared
source's microseconds and a corresponding original native-time bound. A canceled
`drive` future preserves all physical read/write cursors and accounting. Its
optional Tokio deadline is only a caller observation budget; it never renews or
cancels an operation. Clock rollback cannot extend the original native bound.

`cancel` removes originals that have no written bytes when physically possible. A partial original retains its immutable suffix on that same MQ, under the first
finite native retirement grace. Once wholly written, it completes locally with
its exposure; its never-reused late RID is ignored. Unlike IDENTITY's
FIFO-only wire, NAMECACHE needs no pending response tombstone after whole write. Repeated cancellation does not extend the first retirement bound. First drain
is capped at `min(native-now, original-hard) + grace`, so a late poll cannot
renew an already expired original. A suffix that
cannot drain before the hard bound causes source retirement and local
outcomes for every affected original. There is no remote cancellation receipt,
cache rollback, or promise that an exposed cache/delete did not commit.

On EOF or native/protocol/clock/Resolver failure the physical source stops
before local loss observations. Every unfinished original ends with its actual
Unsent/Partial/Written exposure. No lookup, cache or delete is automatically
replayed. A
malformed known response, wrong operation kind, wrong query, or invalid signature
stops that MQ and never exposes the block as a lookup result.

A clock refusal during public lookup/cache/delete admission also immediately
stops the existing physical source before returning the admission error. One
bounded original loss record remains for the next poll before any new admission;
its original pending operations receive local source-loss outcomes. No later
drive call is needed to prevent further physical I/O.

`close` and Drop stop the original physical owner without sampling the clock. Known I/O/port/protocol causes are retained. The shared CLIENT close port has no
independent close-errno/remote-revocation receipt, and this API invents neither. Local completions remain drainable after close.

## Memory policy

| Resource | Default | Ownership |
|---|---:|---|
| Live requests, drains and undelivered completions |32|metadata grows with admitted originals|
| Total pending and queued outbound capacity |256 KiB|CACHE is charged at retained allocation capacity; LOOKUP and DELETE reserve their wire length|
| Complete encrypted block |63KiB|official public API maximum; exact wire codec remains broader|
| Native complete RX frame |65535bytes|one retained input frame|
| Physical output queue |1frame|original bytes retained through full write|
| Native syscall quantum |65535bytes|explicit configurable nonzero limit|
| Partial suffix retirement grace |5s|first native hard deadline|

LOOKUP and DELETE keep their query in the operation row and encode directly
into the physical queue. The client selects a sole request directly and builds
the RID and deadline indexes when requests first overlap. A shared CACHE
charges the prefix and entire ciphertext allocation, including unused capacity.
If that exceeds the remaining source budget but the wire length fits, the
client attempts a compact frame copy. The charge lasts through a partial write.

Pending lookup results count against the operation limit. Transferable replies
retain at most the configured RX frame capacity each. Unknown RIDs are discarded
before signature verification.

## Tests

`tests/native.rs` drives real native AF_UNIX streams on Unix and Windows using
published ciphertext/query vectors. It covers RID reordering, cancellation,
source replacement, unknown writes and ciphertext-tamper refusal. Original
listener and socket-path ownership remain with the fixture until stream
retirement. The [normal command tests](../../apps/gnunet-namecache/tests/normal_process.rs)
cover the built executable, literal IPC and zone/name-bound record display.
