# Official REGEX IPC server host

`Server::new(core, Limits, Ports { clock, options, unix })` owns the supplied
actual `gnunet-regex-service` Core and kernel Unix/TCP MQs. It starts no DHT,
PILS, resolver, worker, thread or detached task. The coordinator supplies real
PILS signing and the caller-owned native DHT provider described below.

## Public interface

The pinned production service allows one ANNOUNCE and one SEARCH simultaneously
on a connection, with duplicate same-kind requests closing that original source. The Core owns this rule. Host uses official wire codecs, preserving SEARCH C
prefix semantics and refusing malformed known frames. There is no wire RID,
CANCEL, publication ACK or search END/DONE. TOLERANT consumes only unknown message
types without granting an input admission or renewing the first-input deadline.

accept applies the TCP ACL or original kernel Unix UID/GID policy. Unix
socket/parent filesystem permissions belong to the caller's listener startup
and must use the same matching flags. Unadmitted failures close their original
streams and retain errors. The host allocates client rows as connections are
admitted. A row still counts against the client limit after socket close until
Core releases the backend and output work. Polling skips vacant slots, and the
host releases the table storage after the last client has settled.

Each accepted MQ has bounded receive storage. The send queue encodes each
result directly into its final buffer. Each MQ retains at most one result;
slow writes backpressure Core results until their original native deadline closes
that source. Limits default to32 clients,65535-byte frames, one frame/output per
client,15s first/partial input and30s original output lifetime. Live subscribed
searches/announcements do not acquire an invented idle lifetime or fake DONE.

`sample_times()` is the sole native epoch plus original canonical clock source
for Core/coordinator actions. `clock()` clones that same original Arc. The actual
clock subscription and native timers are caller-polled. First/partial/output
hard bounds are stored once, checked before native polls/admission and
never renewed by a canceled drive, queue attempt or retry. `poll_native_guard`
can close expired original sources without sampling canonical time; no pending
clock waiter masks those original physical deadlines.

`core()`/`core_mut()` expose the same distributed Core for original work. The backend must retain leased work data or its owned copy, not drop a borrowed
lease and pretend submission. Only matching original backend results retire jobs. `poll`/`drive` perform bounded fair kernel accept/read/write and Core input/output
transitions. Dropping a drive future retains all fields/cursors/deadlines.

Only positive write progress marks the original Core output exposed; only
whole original frame progress calls written. Public write/close observations keep
those byte facts even if later Core cleanup fails. Internal Copy write
serials map to the original non-Copy branded Core output and have no wire or
success authority. No callback may reenter the borrowed server.

`close_client`, `close_all`, and `reap` require no clock. Actual Framed retirement
precedes Core.disconnect, then original queued/exposed output abortion; unqueued
Ready results are cleared by Core.disconnect. Original sign/DHT retire jobs stay
in Core until the external provider confirms retirement. `PhysicalStopped`
means only all Host MQs closed. `Stopped`/`is_drained` additionally require every
Host client released and Core.quiescent, under that provider receipt contract. The caller must keep driving its original backend before dropping the allocation. Drop force-closes MQ owners; it cannot certify remote cancellation or quiescence.

The actual `driver::Driver` joins this same Server, an owned
`pils::Signer` and an explicitly supplied DHT `Provider`. The signer uses
one existing native PILS client, an exact original identity target and the
original eighty-byte purpose18 material. It retains the result until
its original copied frame is quiescent. Signature cancellation drains or closes
that same original MQ. The default300s signing bound has its own single native
Sleep anchored at original submission; silent peers cannot hide it behind an
indefinite outer wait. Native guard scans allocate no per-poll workspace.

The coordinator grows its operation table on admission up to the configured
limit (default 1,024). It reserves tracking space before calling PILS or DHT, keeps
Core JobIds through DHT submission, results and retirement, compares all three
clock Arcs, and rotates host/PILS/DHT progress fairly. Single-slot signing
backpressure does not lease another signature or block retirement work. Each64
turns yield before new effects, including refresh0. Fatal errors latch before
returning, so uncertain event-consumption failure cannot replay a committed core
mutation. A single acknowledgment slot keeps the already committed pure result
and original operation until Provider.consume succeeds; an error retains the exact
provider event, and shutdown retries only its acknowledgment. No new canonical
sample is needed to acknowledge that existing fact. Stop/drain retains the same
original owners and independent errors; physical host close, signer close and
provider retirement remain distinct.

`dht::IpcProvider` implements the explicit Provider contract with one existing DHT
client and a caller-owned Instance. It grows its tracking table on admission
and keeps the original job available for quiescence and release if admission
fails. Both tables reuse storage while running and free it after shutdown once
their operations have settled. The standard SERVICE frontend
and official STATISTICS publisher live in `adapters/regex-program-std`;
its production `IpcFactory` is installed by `gnunet-service-regex`.
Embedded callers use `startup::serve_embedded` with private REGEX, DHT and
PILS paths and the same clock as those dependencies. Ready means the original
DHT connection is attached and PILS supplied the current peer identity.
Keep both dependencies active through REGEX retirement.

Persistent GETs keep their original JobId/GetId across readonly MQ replacement. GET registration/STOP, queued PUT, source connection and partial-input phases
have fixed native bounds; those bounds never invent a full-search TTL. A new
physical GET registration gets a new phase bound only after the preceding
registration genuinely completed. An unfinished phase keeps its deadline. PUTs
waiting for a connection retain their original expiry and one owned body with
space for the official header. The body budget counts retained capacity; the job
limit bounds header space. The DHT client moves a fitting allocation into its
send queue. Admitted or uncertain PUTs are never replayed.

local whole PUT writing is reported independently, including when its
Core target was already retiring. Source/connect/guard failures remain separate
observations; safe readonly queries retain their logical identity. A complete
received frame is retained until consume, with exact ordered predecessor
arrays and separately bounded path storage; the Core still validates the block. Quiescence/metadata release cannot erase a held reply, failure or terminal fact. Idle shutdown also physically retires a connection attempt with no epoch. The
source is closed only after its events/cursors/debts have settled.

`Driver::try_new` returns `ConstructionFailure` with the same original
Server/Signer/Provider on validation failure. It does not discard
an already-created provider or hide its native/worker debts in Drop. Readonly
peer/provider/metrics views support foreground readiness and diagnostics;
they create no work or success receipt. Diagnostic PUT counters advance only
after original provider admission and never control business progress.
