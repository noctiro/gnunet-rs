# Rust DATASTORE service

`gnunet-service-datastore -c official.conf` runs the independent standard
SERVICE. Shared `-d`, `-h`, `-L`, `-l` and `-v` options select daemonization,
help, logging and version behavior. The same selected clock drives logging and
the server on Unix and Windows.

## Startup and shutdown

Unix prepares activation/TCP before switching USERNAME; new listeners and the
store belong to that account. Windows verifies the configured account against
the primary token before binding or opening storage, and uses native inherited
resources and detached re-exec for `-d`.

`READY` and the separate daemon-parent byte follow backend recovery, actual
listeners and worker construction. Native termination events, parent control or the first
logging error take the ordinary immediate shutdown path. Original operations,
requested DROP and the storage-thread join settle before return. Operation,
worker, stdout and selected-log errors remain independent failure facts.

## Configuration

The installed configuration uses the official SQLite selector and filename:

```ini
[datastore]
DATABASE = sqlite
QUOTA = 32 MB

[datastore-sqlite]
FILENAME = $GNUNET_DATA_HOME/datastore/sqlite.db
```

If omitted, `FILENAME` uses the path above. Use a separate database from the C
service; the Rust schema is private to this implementation. The parent must be
private to the service account.

`QUOTA` defaults to 5,000,000,000 bytes. `[datastore-rust]` sets
`MAX_RECORDS`, `MAX_TRANSACTION_OPS`, `MAX_VALUE_BYTES`, eviction and
connection limits, and `MAINTENANCE_INTERVAL`. The quota accounts for live
records; freed SQLite pages can be reused without shrinking the file.

Set `DATABASE = rust` for the native file store. In a standalone minimal
configuration with no loaded selector, this is also the fallback.
`[datastore-rust] DIRECTORY` defaults to `${GNUNET_DATA_HOME}/datastore/rust`.
`MAX_WAL_BYTES`, `CHECKPOINT_BYTES` and `GARBAGE_ENTRIES` apply to this store.

Set `[datastore] DATABASE = heap` for volatile storage. It does not resolve
a database directory or open any storage files, and its records disappear
when the worker exits. QUOTA, MAX_RECORDS and MAX_TRANSACTION_OPS still apply.

### PostgreSQL

Set the official selector to use a persistent PostgreSQL database:

```ini
[datastore]
DATABASE = postgres

[datastore-postgres]
CONFIG = dbname=gnunet host=/var/run/postgresql
```

This profile requires PostgreSQL 12 or later. The service opens one
connection under the service account, verifies writer ownership and finishes
schema initialization before reporting readiness. Use a direct connection or
a pool in session mode. The service stores records in its own
`gnunet_rust_datastore_v1` schema; it neither reads nor modifies the C plugin
schema. The initial role needs CREATE on the database. An existing schema
can use a separate runtime role with schema and sequence USAGE, and SELECT,
INSERT, UPDATE, DELETE and TRUNCATE on the table.

QUOTA, MAX_RECORDS and MAX_TRANSACTION_OPS also apply here; local directory,
WAL and checkpoint settings do not. See [connection settings](../../adapters/postgres-std/README.md)
for endpoints, TLS and timeouts. The standalone service enables SQLite and
PostgreSQL by default. Use `--no-default-features --features sqlite` or
`--no-default-features --features postgres` to select just one SQL backend.

## Access and persistence

New Unix socket/parent permissions follow the configured credential policy:
owner 0700/0700, group 0770/0750, or local 0777/0755. Existing parents and inherited
socket permissions remain unchanged. Filesystem creation permissions and actual
kernel UID/GID checks are independent; the server applies both. Database parent
directories remain private. Windows applies the corresponding native local
listener ACL and peer identity policy.

See the [storage contract](../../adapters/datastore-std/README.md#storage-and-recovery)
for transaction settlement and recovery.
