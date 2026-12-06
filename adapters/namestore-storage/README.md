# NAMESTORE storage

`gnunet-namestore-storage` owns Rust NAMESTORE storage. The service and offline
database tool select the same backend, inventory bounds and exclusive writer
lease through `database::Selection`. The adapter does not open IPC listeners or
start a worker.

## Open and maintenance

`database::Options::read` selects the native snapshot directory and bounds from
`[namestore-rust]`. `Options::new` binds an explicit absolute directory and
limits. `Options::recover` streams records into the inventory and returns it
with the original writer. New storage commits an empty image before serving.
A previously marked directory must have a valid canonical image to recover.

The [offline command](../../apps/gnunet-service-namestore/README.md#offline-maintenance)
uses `Selection::maintain` to initialize absent storage, validate an existing
one or replace an intact snapshot without interpreting its old inventory.
An uncertain replacement retains its publication failure. See the
[snapshot store](../snapshot-std/README.md#initialization-and-transaction-contracts)
for the native durability and recovery contract.

The `sqlite` and `postgres` features enable independent SQL backends. Each
recovers a bounded inventory under the writer lease and commits the row delta
and its generation in one transaction. An uncertain write fences service
publication. The schemas are independent of the C plugin's internal tables.
SQLite stores its rollback journal beside the database, so the database
directory must be private to the service account.
See the [service configuration](../../apps/gnunet-service-namestore/README.md#configuration-and-storage)
for deployment settings.

## Service publication

`encode_snapshot` checks the immutable after-image against the body bound
and retains it for streaming serialization by the snapshot writer. SQL backends
borrow row deltas from the same prepared mutation. Both store the local
withdrawal horizon as row metadata, separately from the record bytes used by
IPC and publication. The
[service adapter](../namestore-std/README.md) owns worker admission and the
link between the original commit receipt and client replies.
