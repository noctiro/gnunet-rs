# Official IDENTITY SERVICE host

`gnunet-identity-host` is a caller-driven local/TCP accepted-MQ adapter on Unix and Windows for the active GNUnet v0.29.1 IDENTITY protocol. It requires the separately frozen `gnunet-identity` core/wire. It implements START inventory/end/subsequent updates, supplied-key CREATE, RENAME, DELETE, exact LOOKUP and longest SUFFIX lookup. This source version has no public get/set-default operation; no old default map or invented message is added.

The caller uses `database::recover` to obtain the inventory and its exclusive
store, starts `Worker` with that store, and owns `Server` polling and shutdown.
Admission applies the configured IP ACLs and kernel Unix UID/GID checks. Each
connection has a first-input deadline, and a partially received or blocked
request keeps its original deadline. Monitors may idle after initialization.

`Core::begin` prepares an immutable after-image. The worker accepts a reference
to that snapshot before `Core::queued` and streams it to disk. `Core::commit`
requires the worker's receipt after synchronization, atomic replacement,
exact readback and namespace fencing under the [shared store contract](../snapshot-std/README.md#initialization-and-transaction-contracts).
CREATE puts RESULT before UPDATE on the owner's FIFO; RENAME and DELETE put
UPDATE before RESULT. Lookup miss is result 200; only START has an end marker.

The owner and each pending output retain original typed source identities. Source loss closes its original descriptor first and erases its RX/TX/views. It does not cancel an admitted disk mutation; its eventual commit still updates other original monitors, without rebinding a recycled client slot. Dropping a drive future preserves cursors. Clock/provider failure closes every original MQ without requiring that provider. Shutdown closes MQs first, drains the original disk result and joins the sole original worker.

The reactor polls ready sources and uses one native timer for the earliest
deadline. A request waiting for storage or snapshot space keeps its original
input deadline. A storage commit or the release of snapshot space makes the
corresponding requests eligible to retry, even without socket activity. Output
cursor queues grow on demand up to their per-source limit.

## Independent private store

The store publishes its private directory with the platform's owner and access
policy. Recovery requires the `.identity-rust-store` marker and an intact
snapshot for existing directories. A newly created directory synchronously
commits an empty inventory as generation 1 before any worker starts. The
Rust snapshot format is independent of C identity files; the service does not
import `[identity] EGODIR` or `SUBSYSTEM_CFG`.

Regular files are private, effective-UID-owned, single-link, CLOEXEC and opened without following a final symlink. A held exclusive file lock and directory/marker/lock/image inode fences protect the original writer. Names never become filenames. Snapshot bodies contain plaintext secret serializations under these private permissions; no encrypted-at-rest or secure disk-erasure claim is made. Recognized private prepublication temporaries can be removed only under that writer lease; unknown entries cause refusal. Only production Store reads/checksums its own marker-qualified snapshot. Errors preserve the stage/errno and independent owned-temporary cleanup failure. Attempted publication or a lost fence is Unknown, latches the writer, closes MQs and requires explicit fresh recovery. No rollback or guessed success occurs.

Current, staged and queued historical revisions share unchanged ego rows under
the [snapshot budget](../../crates/gnunet-identity/README.md). `SNAPSHOT_BYTES`
bounds their ordered indexes and distinct rows. Recovery builds ego rows from
the held file with one reusable name buffer; it exposes the inventory only
after the store verifies the checksum and file identity and the core validates
the names. Writes retain the staged snapshot and use bounded zeroizing scratch
space for encoding and readback. IPC frames have separate zeroizing buffers.
Diagnostics omit keys and serialized data.

Queued cursors share a count per revision. The live inventory counts toward the revision limit even when no cursor holds it. If a commit exceeds that limit, the server closes sources holding the oldest queued revision until the limit is restored.

## Execution boundary and limits

Filesystem syscalls such as fsync/rename can block in the OS. The finite storage wait closes network sources and stops new admissions; it cannot prove cancellation of an in-progress filesystem syscall. Explicit shutdown and emergency Worker Drop join the original worker, and may wait for OS IO. There is no detached late publisher and no invented finite-time join. `File`/socket Drop does not expose a separate close errno. Namespace fencing assumes a private cooperating same-UID namespace, not a hostile same-UID writer racing pathname syscalls. Atomic full snapshots are bounded and simple; they do not provide a WAL throughput guarantee.
