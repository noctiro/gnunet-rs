//! Internal SQLite format ownership and the durable, unsigned UID high-water mark.

use gnunet_sqlite_host::{Error, Schema, SchemaPolicy, SchemaState};
use gnunet_types::Error as Fault;
use rusqlite::{Transaction, params};

const ROWS: &str = "CREATE TABLE datastore_rows (
    uid BLOB PRIMARY KEY CHECK (length(uid) = 8 AND uid > X'0000000000000000'),
    key BLOB NOT NULL CHECK (length(key) = 64),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 4294967295),
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 4294967295),
    anonymity INTEGER NOT NULL CHECK (anonymity BETWEEN 0 AND 4294967295),
    replication INTEGER NOT NULL CHECK (replication BETWEEN 0 AND 4294967295),
    expiration BLOB NOT NULL CHECK (length(expiration) = 8),
    value BLOB NOT NULL
) STRICT, WITHOUT ROWID";

const STATE: &str = "CREATE TABLE datastore_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    highwater BLOB NOT NULL CHECK (length(highwater) = 8)
) STRICT, WITHOUT ROWID";

const FORMAT: Schema = Schema::new(*b"GDSR", 1, &[ROWS, STATE]);

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<u64, Error> {
    match FORMAT.ensure(tx, SchemaPolicy::Initialize)? {
        SchemaState::Created => {
            tx.execute(
                "INSERT INTO datastore_state VALUES (1, ?1)",
                [0_u64.to_be_bytes().as_slice()],
            )
            .map_err(|error| Error::sqlite("create-highwater", error))?;
            Ok(0)
        }
        SchemaState::Present => tx
            .query_row(
                "SELECT highwater FROM datastore_state WHERE singleton = 1",
                [],
                |row| row.get::<_, [u8; 8]>(0),
            )
            .map(u64::from_be_bytes)
            .map_err(|error| Error::sqlite("read-highwater", error)),
        SchemaState::Vacant => Err(Error::fault("read-highwater", Fault::Storage)),
    }
}

pub(super) fn advance(tx: &Transaction<'_>, previous: u64, next: u64) -> Result<(), Error> {
    let changed = tx
        .prepare_cached(
            "UPDATE datastore_state SET highwater = ?1 WHERE singleton = 1 AND highwater = ?2",
        )
        .and_then(|mut statement| {
            statement.execute(params![
                next.to_be_bytes().as_slice(),
                previous.to_be_bytes().as_slice(),
            ])
        })
        .map_err(|error| Error::sqlite("advance-highwater", error))?;
    if changed != 1 {
        return Err(Error::fault("highwater-conflict", Fault::Stale));
    }
    Ok(())
}
