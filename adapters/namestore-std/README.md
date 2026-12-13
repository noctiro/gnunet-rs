# Actual NAMESTORE SERVICE adapter

`gnunet-namestore-host` is a caller-driven Unix/Windows SERVICE owner for the active
v0.29.1 protocol. It composes the pure NAMESTORE Core/streams with shared
SERVICE accepted connections, ACL/credentials, canonical clock and retained
Framed I/O. The server borrows one explicitly started `worker::Worker`; the
worker owns the backend lease and returns the original persistence result.

The shared [NAMESTORE storage adapter](../namestore-storage/README.md)
recovers the inventory and qualifies its writer before the service accepts
clients. The service exposes its options through `database`.

Accepted sources get their own identities, deadlines and cursors. ACL and Unix
credential admission precede private frame allocation.
[Snapshot contract](../snapshot-std/README.md#initialization-and-transaction-contracts) ·
[Offline command](../../apps/gnunet-service-namestore/README.md#offline-maintenance)

## Commands and persistence

The service handles STORE batches and single_tx, filtered Lookup,
ZoneToName, credited iterator START/NEXT/STOP, monitor START/NEXT/SYNC and
editor-hint operations. Empty records remove labels through Core policy; empty
STORE is a no-op decision. With single_tx false, a failing later set can
leave a prepared successful prefix: that prefix is durably committed through the
same worker before the returned error code is sent. No standalone
TX_CONTROL message or fabricated rollback is introduced.

A mutation retains its immutable after-image and exact row changes under the
Core's memory budget. The worker streams a native snapshot or executes the
changed SQL rows. Both consume a reference to the same prepared mutation.
Only actual admission calls `Core::queued`. Transaction and stream authority
stay on the service thread. The original completion must match the job
and expected committed generation before `Core::commit` publishes
the result. A prepublication failure aborts the mutation; an unknown outcome
fences Core reads and mutations, stops MQs and requires store recovery. A client
close never cancels or replays its already admitted storage mutation.

Socket polling performs only bounded CPU preparation and nonblocking worker
admission. Database writes are outside the socket poll. One writer lease
covers recovery through shutdown. SQLite runs on its original blocking
owner; PostgreSQL uses an asynchronous session. Both return the same
publication receipt to the service.

The service retires expired private withdrawals through the same writer.
Retirement has no client reply or record event. It yields between batches for
client writes, backs off when retained snapshots consume the next image's
memory credit, and stops admitting new work during shutdown.

Lookup and reverse replies use owned Query results and represent real
misses. A completed reverse lookup with no matching delegation returns the public
API's NO_RESULTS code and echoes the request's supplied opaque zone key. The
official C client reads that field before routing NO_RESULTS to its normal empty
result callback. Actual errors remain errors, including raw peer ZONE_NOT_FOUND
responses. Rust still accepts the reference service's keyless error frames
without copying its C reader assertion defect. Editor begin returns the
optional previous hint. Conditional editor replacement is a distinct
state-changing command; MQ close does not promise advisory unlock. Private keys,
records and hints are encoded into erased frames without automatic Debug/JSON. The built-in `critical_type` predicate matches the pinned GNS plugin's four
critical types; DNS returns false and other active built-ins provide no callback. No C plugin is loaded. Embedders inject their extended registry predicate.

## Real stream queues and slow monitors

Each source admits a bounded number of iterators (default one, matching the
public C exclusive iterator handle) and one independent monitor. The table
grows on demand, schedules live cursors, and releases its allocation when the
last cursor retires. The pure stream captures its Core snapshot and source
domain and produces immutable Record/End/Sync descriptions. Native code
preflights, encodes one erased frame,
actually enqueues it, and only then calls queued on the same original Write. Only positive original native writes call exposed; only that frame's complete
native write calls written. Raw RID, private stream generation, source Client,
native frame serial and pure Write remain distinct. Reusing a request ID cannot
redirect an old output callback. A stopped stream retains its already admitted
suffix until write or source retirement; STOP invents no End/ack.

Monitor NEXT credit is granted from a complete admitted input, not from
an invented ACK. Record results consume credit; SYNC and invisible revisions do
not. Every committed revision, including hints and withdrawal retirement, is
offered exactly once. A monitor opened after a commit has that state in its
initial snapshot and is not rebound to an older Change.

One original notification debt is retained globally. Further mutations wait in
their original bounded RX frames until that debt releases. For record-producing
Store commits, its result waits until every original live target monitor's
queued_revision covers the complete selected batch, or that exact physical source
retires. Actual local queue admission is not consumer processing. No committed
change is silently dropped. Invisible revisions are offered but need not wait
for record processing. Per-monitor pure backlogs and Core retained memory remain
bounded. A slow monitor is physically retired at the first notification/output
deadline, which releases that source's obligation. A refused offer is retried
when that monitor frees a backlog slot. Other monitors and replacement
connections do not affect its deadline.

Sources keep bounded FIFO business replies. Queue overflow, permanent oversize,
malformed data, stale references and expired first-input/output lifetimes close
the original MQ. Temporary capacity retains the input/cursor under its
first finite lifetime while other sources, flow-control input, worker results
and stream writes keep progressing. There is no unbounded diagnostic/job queue.

## Resource and close boundaries

The defaults allow 32 connections, 8 pending replies and one queued output frame
per connection, with frames up to 65,535 bytes. Each connection can open one
iterator and one monitor. A monitor can retain 8 committed changes and scan 16
rows per turn. The snapshot body is limited to 8 MiB, and input, output and
storage lifetimes default to 30 seconds. Connection and iterator storage grows
on admission. A bounded FIFO schedules sockets on readiness, monitor delivery,
deadlines and shutdown. A complete input waiting for the writer stays in its
original frame until the commit and notification obligations settle. Waiting
writers take turns, one per available admission. Capacity waiters retry on the
next turn without waking the service themselves. The service uses the
[shared activity budget](../service-runtime/README.md#clocks-and-waits).
Core limits also bound labels, zones, record sets and retained memory. The
foreground exposes explicit overrides.

`close`, `close_all`, Drop and shutdown independently retire native MQs without
reading the clock before each pure stream's source_lost receipt. Original debt
flags are reported after physical retirement. A fatal clock/storage cause closes
all MQs before returning. Shutdown stops admission, consumes the original
storage result, then joins the worker. The socket grace does not bound an OS
fsync or rename. Only the original physical result permits commit. No late
result is sent to a replacement Client allocation.
