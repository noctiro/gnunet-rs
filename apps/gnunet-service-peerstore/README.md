# Independent PEERSTORE standard SERVICE

Run `gnunet-service-peerstore -c official.conf`. The standard service options
are `-c/--config`, `-d/--daemonize`, `-h/--help`, `-L/--log`,
`-l/--logfile`, and `-v/--version`.

Set `[peerstore] DATABASE = sqlite` to use the database at
`[peerstore-sqlite] FILENAME` (default: `${GNUNET_DATA_HOME}/peerstore/sqlite.db`).
The parent directory must be private to the service account. SQLite storage
uses a Rust schema and does not adopt C databases. `DATABASE = rust` or an
unset selector uses the native WAL in `[peerstore-rust] DIRECTORY`
(default: `${GNUNET_DATA_HOME}/peerstore/rust`).

## Native startup

Startup captures original activation/parent-control descriptors first, selects options/logging, then uses the explicit fresh single-thread daemon boundary if requested. Configured account resolution and TCP/inherited-listener preparation precede identity application; new Unix endpoints finish under the target account. Every listener is complete before opening storage or starting its one bounded worker. READY is sent only after the original server is fully constructed and stdout is flushed; the daemon's original status writer reports ready once. Earlier errors and clean pre-ready stops report failed startup. No runtime task performs a process identity change.

Windows captures native activation/bootstrap, verifies the selected process SID,
and registers its qualified parent and native stop subscriptions before opening
the same storage or worker. Both platforms share one foreground and Reporter.
Readiness acknowledgement has a fixed deadline and observes stop/logging failures.

## Configuration

`[peerstore]` sets the listener, access lists, Unix credentials, `USERNAME` and
`USE_INCLUDED_HELLOS`. Startup retires expired records before importing bounded
HELLO files as binary cache records. Consumers verify the signatures and
addresses they use.

`[peerstore-rust]` resource keys are `MAX_RECORDS`, `MAX_LIVE_BYTES`, `MAX_WAL_BYTES`, `CHECKPOINT_BYTES`, `MAX_CLIENTS`, `MAX_OPERATIONS`, `FILTER_BYTES`, `MAX_RECORD_BYTES`, `MONITOR_QUEUE_RECORDS`, `MONITOR_QUEUE_BYTES`, `WORKER_QUEUE`, `IO_SLICE_BYTES`, `MAINTENANCE_INTERVAL`, `MAX_INCLUDED_HELLOS`, `HELLO_DIRECTORY` and `SHUTDOWN_GRACE`. `MAX_WAL_BYTES` and `CHECKPOINT_BYTES` apply to the native WAL only. `WORKER_QUEUE` must be at least `MAX_CLIENTS + 1`. `MAX_RECORD_BYTES` defaults to 65535, including padding from C monitor producers. Record and filter slots allocate payload memory on demand within these limits. Per monitor, up to 256 deferred updates and 1 MiB of retained bytes may wait behind the active frame by default. Setting either monitor queue limit to zero disables deferred updates.

## Shutdown

Native termination and diagnostic IO failure request the configured soft lifetime: monitors do not keep the service alive and ordinary MQs receive one fixed finite grace (default 10 seconds). A second signal or that original deadline forces local source cleanup. Original admitted disk work still drains and the original worker is actually joined. Service errors, server cleanup, joined worker failure/missing receipt, outer fallback join and diagnostic/output failures are preserved independently; no earlier `result?` hides later failures. A local source stop is not a disk completion, and a status byte is not a remote delivery receipt.

Socket grace cannot force-cancel synchronous OS file operations, admitted fsync/rename or thread join.
