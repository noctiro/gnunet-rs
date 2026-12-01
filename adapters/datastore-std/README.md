# Native DATASTORE client and service

`gnunet-datastore-host` provides the native GNUnet DATASTORE client, service and
independent storage backend on Unix and Windows.

## Client interface

The client uses the shared DATASTORE protocol owner and native CLIENT channel.
Construct `ProtocolClient` over reusable `Slot` and `ReservationSlot` storage,
then move it into `Client` with an explicit `EndpointSource` and bounded frame
and reply limits. Each admitted request is encoded into an owned frame, which
moves directly to the write queue and is released after the final write. Idle
slots need no wire buffers. No service or background task is started.

Submit requests and call `drive` until the result is available through `take`.
`Taken` retains the STATUS/DATA/DATA_END bytes; DATA is already terminal.
One physical stream has one request in flight. Partial input/output and original
deadlines survive dropped drive futures and observation timeouts. Reply storage
is reserved before the pure owner accepts a response. Large replies keep the
original receive allocation, charged against the retained reply byte limit.

Cancellation removes a leased frame only when framing proves zero written bytes. Written requests retain ownership while draining their reply or until
bounded physical retirement. PUT/REMOVE/replication can have uncertain effects
after loss and are never replayed. Reservation numbers belong to their original
connection; invalidated numbers cannot authorize a replacement MQ. Duplicate or
failed written PUTs still consume their reserved budget. DROP has no service ACK;
full write is unconfirmed and physically closes the dedicated connection.

`cancel_and_retire` supports cleanup without a new clock sample. It cancels the
original operation and physically retires its MQ/connection attempt; the last
validated canonical time is used only for retirement. Actual terminal replies,
other operations' loss/uncertainty and invalidated reservations remain available
to their original owners. An absent protocol epoch does not claim that no native
connection attempt existed. A later independent read may reuse the client with
a fresh request and original new bounds.

The SDK opt-in is `official-datastore`. It preserves caller-selected Resolver and
clock ports.

## Service interface

With `server` (SDK `official-datastore-server`), `server::Server` accepts shared
Unix/TCP listeners over `gnunet-datastore::Service` and any explicit `Backend`.
It starts one bounded, serialized storage worker. The connection and
reservation tables allocate as clients connect and reserve quota. Each socket
retains its original job and at most one reply. Socket and worker readiness
schedule the original client; shutdown also schedules idle clients. Large
requests move their receive allocation to the worker; small frames use a
reusable receive buffer.
A closed socket still counts against the connection limit until the worker
has settled its job and released its reservations. Dropped waits preserve
original jobs and streams. GET, zero-anonymity, and replication reads prepare
only the selected reply's encoded size and read the value directly into that
frame. Replication decrements the score after the value has been verified. An
uncertain commit closes the physical MQ and fences all service
clients. `shutdown` settles original work, applies a requested DROP and joins
the worker. Dropping the owner requests termination without claiming
filesystem quiescence.

A service reservation holds one quota balance: content bytes plus 256 bytes for
each estimated entry. PUT consumes its actual value size and entry overhead from
that balance. An underestimated or exhausted reservation can use ordinary free
quota; every other client's reserved balance still lowers the backend ceiling.
This accepts normal C FS publications whose estimate omits encrypted-block tags,
without unsigned underflow or treating entry estimates as write permissions.
Duplicate and failed PUTs consume the covered balance. Release and disconnect
return only the remaining quota; RIDs remain bound to their original connection.

## Storage and recovery

`backend::Store` is an independent native implementation: metadata
indexes, immutable UID value files, and checksummed WAL and checkpoints.
Checkpoints and WAL records stream in bounded blocks. Recovery reuses its WAL
buffers and builds the live UID directory directly in bounded metadata pages.
Deletes compact the affected pages and update only the affected key buckets.
`Store::open_and_fold` builds dependent state from the same checked value
handles and returns it after the final namespace and WAL checks. The key index
keeps a process-local hash and inline single UIDs. Reads and duplicate checks
confirm the complete key in the UID directory. Values are arbitrary bytes under
arbitrary keys. Duplicate identity is key plus exact value; merges preserve UID,
type and anonymity, saturate counters, and take the latest expiration.
Replication uses page summaries to choose a random UID rank among records with
the highest score. It durably decrements the selected record before returning
its original score. PUT and required quota eviction share one atomic commit;
a bounded refusal does not partially evict. Reclamation reads the committed
expiry and retention orders with the proposed row overlaid. Only selected rows
consume the record budget, and the order indexes change when the WAL commits.
This policy and score
reporting profile do not copy every C backend's choice. Values stay on disk
until a caller provides a read destination. Configured record, log, and
transaction bounds are separate from the official logical quota. DROP releases
the indexes after the clear commits.

Each value uses a private staging name derived from its UID. The value data
is synchronized before publication. Both naming changes precede a single
directory sync and the WAL append. A retry or an orphan cleanup slice can
retire an uncommitted staging name. A linked pair is removed only when both
names select the same original private object and there are exactly two links.

An uncertain WAL append retains its original cause and candidate sequence. `recover` or reopening explicitly settles complete transactions; a torn final
tail can be truncated, while complete corruption is refused. Snapshot replacement
retains original image handles and admits only the exact selected or pending
candidate during explicit recovery. Cleanup problems
after a durable logical commit remain available through `cleanup_failure`. The backend never opens or migrates C SQLite files or invokes a C service/FFI.

Storage roots must be private to the process user; existing public directories
are refused rather than silently changing their permissions. File-data
synchronization and logical WAL commit are distinct from naming
barriers. `Store::directory_sync` reports the last successful observation covering
the values directory, store root and its parent. A pending naming operation or
fenced store returns `None`.
[Native naming barriers](../native-std/API.md#anchored-filesystem-operations)

## Configuration and examples

See the [service process](../../apps/gnunet-service-datastore/README.md) for
configuration and CLI use. External interoperability requirements are defined by
the [central protocol contract](../../spec/gnunet/README.md).
