# NAMESTORE service

`gnunet-service-namestore` hosts the official NAMESTORE IPC protocol through the
[shared host](../../adapters/namestore-std/README.md) with SQLite, native snapshots
or PostgreSQL. Standard SERVICE options are `-c`, `-d`, `-h`, `-L`, `-l`,
`-v`.

## Source and platform ownership

`main.rs` owns diagnostics, `settings.rs` configuration, and `foreground.rs` the
caller-driven Server/worker/Resolver loop. `lifecycle.rs` retains cleanup facts.
The same business and protocol code runs on Unix and Windows.

`unix.rs` captures original descriptors and detaches before runtime or account
lookup. TCP/activation preparation precedes privilege selection; new local
listeners finish under the selected UID/GID. `windows.rs` captures native
activation and parent bootstrap, checks configured `USERNAME` against the
primary-token SID, and selects managed detachment or standalone re-exec before
registering stop handlers. Inherited socket ownership is retained.

## Configuration and storage

Use standard `[namestore]` listener and ACL settings. The installed profile
selects SQLite. The daemon and offline tool build SQLite and PostgreSQL by
default; tailored builds can choose either feature independently.

### SQLite

```ini
[namestore]
DATABASE = sqlite

[namestore-sqlite]
FILENAME = ${GNUNET_DATA_HOME}/namestore/sqlite.db
INIT_ON_CONNECT = YES
```

These are the default SQLite settings. Use a separate private file for each
instance. `INIT_ON_CONNECT = NO` requires prior initialization before starting
the service. The Rust backend owns its own schema and refuses databases with
unrelated schemas, including the official C plugin's internal tables.

### Native snapshots

`DATABASE = rust`, or an absent selector in a minimal configuration without
installation defaults, selects a native snapshot. `[namestore-rust] DIRECTORY`
selects an absolute private Rust namespace, defaulting to
`${GNUNET_DATA_HOME}/namestore-rust-v1`. Parents may exist; the final directory
must be fresh or already contain the exact Rust marker and canonical state.
For a local-only service:

```ini
[namestore]
UNIXPATH = ${GNUNET_RUNTIME_DIR}/namestore.sock
UNIX_MATCH_UID = YES

[namestore-rust]
DIRECTORY = ${GNUNET_DATA_HOME}/namestore
```

On Windows, use absolute native paths. A new store commits the valid empty
canonical format under its original lease before worker startup or readiness.
An existing marked store with missing or malformed canonical state is refused.
Snapshot capacity must fit the 12-byte empty authority before opening storage.
The [shared snapshot contract](../../adapters/snapshot-std/README.md) defines
private creation, original-object fences, native file synchronization and
explicit directory-barrier availability. C databases are not imported.

### PostgreSQL

Select `DATABASE = postgres` in `[namestore]`. For example:

```ini
[namestore]
DATABASE = postgres

[namestore-postgres]
CONFIG = postgres://gnunet@localhost/gnunet?sslmode=require
INIT_ON_CONNECT = NO
```

`CONFIG` accepts a PostgreSQL URI or keyword string and defaults to
`postgres:///gnunet`. `INIT_ON_CONNECT` defaults to `YES`; set it to `NO` to
require offline initialization. `ASYNC_COMMIT` defaults to `NO`. With `YES`,
normal acknowledged writes can be lost after a PostgreSQL crash. Initialization
and reset still commit synchronously. See the
[PostgreSQL adapter](../../adapters/postgres-std/README.md) for transport and
timeout settings. Restrict the database and its backups to operators authorized
to read the private NAMESTORE inventory. Rust uses an independent schema in the
selected database.

## Offline maintenance

`gnunet-namestore-dbtool` uses the service's storage path and exclusive writer
lease. Run it under the configured service account. Stop the service before
opening its store with this command.

```sh
gnunet-namestore-dbtool -c gnunet.conf --plugin sqlite --init
gnunet-namestore-dbtool -c gnunet.conf --plugin sqlite --reset
```

Use `--plugin postgres` or `--plugin rust` for the other backends. Without an
action flag, the tool opens the backend using its configured initialization
policy. `--init` can create the SQL schema even with `INIT_ON_CONNECT = NO`;
an intact inventory is validated and kept. `--reset` discards the local rows
under the original lease and advances the generation. Previously published
GNS records retain their original lifetime.

## Readiness, stop and errors

READY follows listeners, recovery, original worker and Server, an installed stop
check and output flush. Only then does the native callback acknowledge the
original parent. Shared stop subscriptions retain parent EOF separately from
interrupt/terminate; Windows also observes native console termination.

One finite native grace bounds new socket work. Shutdown closes actual sources,
retires the Resolver, drains the original storage completion and joins its worker.
Canceling a wait retains its original owner; a timeout cannot cancel a kernel
filesystem syscall or claim a join. Startup/runtime failures retain original
operation and independent cleanup/diagnostic causes. Logs omit private requests,
labels, keys and snapshots.
