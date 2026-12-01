# Native PEERSTORE service and durable WAL

`backend::Wal::open(directory, limits)` opens this independent Rust backend under a process writer lock. It uses the private `GPSW1` file format only on disk; public IPC remains the official GNUnet protocol. No C/SQLite implementation is loaded and no existing transport-specific journal or C sqlite file is migrated or overwritten.

## Journal and native storage

The catalog keeps one encoded record per UID with its string offsets. A
compact IPC frame with canonical string fields shares its allocation with
the catalog. The WAL writes a canonical STORE prefix and the same record
tail. Frames with padded strings are normalized before admission. The UID
table and indexes grow within the record cap. Each index holds one fingerprint
and UID per row. Reopen builds the peer index. The subsystem and key index
is built on demand when a query needs it; allocation refusal falls back to
the original UID scan. A selective lookup uses the smaller applicable range
and checks the complete selector. Dense iteration can advance directly in UID
order. MULTIPLE appends a new UID.
REPLACE removes the exact subsystem, peer and key tuple and assigns a new UID.
Expiration removes records whose expiry is strictly before the cutoff. A
tracked lower bound skips maintenance when no record can have expired. If
REPLACE removed the earliest expiry, the next relevant cutoff checks the
surviving rows before writing an expiration transaction. The tables trim spare
capacity after large removals.

The catalog checks quotas and reserves space before the journal appends, then
installs the change after the original file is synchronized and its writer
fence is verified. Appends and checkpoints write transaction metadata, record
slices and checksums without joining them in a temporary buffer. Checkpoints
preserve live rows and the highest committed UID. Reopen replays complete
transactions within the observed file length with bounded read-ahead. Record
bodies are retained by the catalog; expiration entries use a fixed buffer.
Reopen retires only an incomplete trailing entry. A corrupt complete entry is
preserved and refused. An uncertain write closes admission and retains the
original native failure.

The namespace backend retains original native directory, lock and WAL handles,
using complete platform file identities. Unix operations are descriptor-relative;
Windows uses native relative handles and private DACLs. Checkpoint publication
installs the original staged file without reopening its path. Interrupted writes
are not retried; a staging-cleanup failure remains independent of the original
failure. The terminal worker receipt retains the
[native directory barrier](../native-std/API.md#anchored-filesystem-operations)
separately from file synchronization.

## Included bootstrap HELLOs

`bootstrap::Directory::configured(config)` selects the official `[peerstore]
USE_INCLUDED_HELLOS` switch. Enabled imports read the `hellos` child of
`[PATHS] GNUNET_DATADIR`, falling back to the installation `DATADIR`. An embedded
host must extract its packaged HELLO resources into that readable directory.
The selected path is made absolute during configuration. Direct typed policies
require an absolute path. The caller keeps this trusted asset directory and its
contents stable until import ends; the importer retains the original native
directory for enumeration and no-follow ordinary-file opens. This refuses
symlink/FIFO substitution without claiming a frozen filesystem snapshot.
`[peerstore-rust] HELLO_DIRECTORY` selects an explicit directory;
`MAX_INCLUDED_HELLOS` bounds all traversed entries, including non-files, and
defaults to 1024. Disabled imports and missing directories are empty.

`bootstrap::Import::open(directory.as_ref(), profile, now)` is a synchronous,
caller-driven cursor. Each file is limited to 65535 bytes, checked under the
selected signature profile and UTC observation, and encoded as an ordinary
binary HELLO record. Input and decoded address buffers grow on demand and are
released when the cursor ends. Oversized, malformed, invalidly signed and expired
files produce `Event::Skipped`; native, allocation and traversal failures stop
the cursor.
`Event::Included` retains immutable bytes for one `Wal::import_hello(&included)`
operation. This returns `StoreOutcome::AlreadyPresent` for an exact committed
ordinary public record, comparing peer, subsystem, key, value and expiry, and
performs no write. Normal official IPC MULTIPLE still appends duplicates.
Each new store commits independently; a later failure does not roll back
earlier stores or authorize retry of an unknown original store. These public
records grant no managed local origin or stronger address authentication.

## Worker and framing

The foreground explicitly calls `Worker::start(wal, capacity)` once for the whole service. The command and result queues grow on demand up to the configured limit (1..=4096), and return original results in submission order. The thread receives owned STORE frames, scan filters and maintenance commands under private worker jobs. MQ and operation tokens stay with the socket owner. A poisoned WAL cancels queued commands before they start.

`server::Server::new(core, &mut worker, limits, options, access, clock)` borrows this independently owned worker. Construction performs no thread creation, so a constructor error leaves the original worker available for explicit drain/join. Every STORE, record scan, expiration and checkpoint syscall runs in that worker, outside socket poll. The socket owner retains one Framed RX/TX cursor and immutable output origin per source; waiting-future cancellation does not clear them. Input acceptance, worker admission, disk commit, local frame write and application consumption are separate facts.

With growing core slots, a large STORE moves its receive allocation after
the worker channel and job tracker have reserved space. The core and worker
share that allocation until completion. An iteration shares one selector
across its worker queries. A scan result shares the catalog's record
allocation, including rows loaded from the WAL on restart. The core encodes
the issuing operation's RECORD prefix and the send queue writes the prefix
and original tail in order. Live monitors can also share the canonical STORE
tail after commit. Pending replies keep their data through partial writes even
if the catalog replaces or expires the original row.

The reactor rotates between connections, worker results, scans, accept and
maintenance. Core clients and native connections share a reserved slot.
Readiness and logical events schedule only the affected connections, including
replies prepared by a worker completion and inputs waiting for a worker slot.
Retirement removes the original wake registration before the slot is reused.

A monitor that skips the initial scan prepares SYNC before the next business
class. SYNC occupies the single response slot without using record credit. If
an entitled live update cannot pass that barrier or fit the source's budget,
the reactor closes that source and continues retiring worker results.

The foreground reserves at least one worker job per client plus maintenance
capacity. Closing a connection does not cancel an admitted write. Shutdown
closes local connections, drains admitted jobs and joins the original worker.
The terminal worker report retains any original uncertainty.

## Resource bounds

Defaults: 4096 live records, 8 MiB of live record frames, a 16 MiB WAL and a 12 MiB checkpoint threshold. The service allows 16 connections, 64 operations, 1024 filter bytes per operation, 65535 record bytes per connection and 17 worker jobs. The configured connection, operation and job limits do not allocate rows up front. The [service core](../../crates/gnunet-peerstore/README.md) defines record and filter lifetimes. WAL capacity includes header and transaction metadata.
