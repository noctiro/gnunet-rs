//! Format ownership and generation compare-and-swap.

use super::{Error, Fault};
use gnunet_sqlite_host::Schema;
use rusqlite::{Transaction, params};

pub(super) const INITIAL_GENERATION: u64 = 1;

const INVENTORY: &str = "CREATE TABLE inventory (
    serial BLOB PRIMARY KEY CHECK (length(serial) = 8),
    zone_key BLOB NOT NULL CHECK (length(zone_key) = 36),
    label BLOB NOT NULL,
    record_count INTEGER NOT NULL CHECK (record_count BETWEEN 0 AND 65535),
    records BLOB NOT NULL,
    hint BLOB,
    withdrawal BLOB CHECK (length(withdrawal) = 8 AND withdrawal <> X'0000000000000000'),
    CHECK (record_count > 0 OR (withdrawal IS NOT NULL AND hint IS NULL)),
    UNIQUE (zone_key, label)
) STRICT, WITHOUT ROWID";
const VERSION: &str = "CREATE TABLE version (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation BLOB NOT NULL CHECK (length(generation) = 8)
) STRICT, WITHOUT ROWID";

pub(super) const SCHEMA: Schema = Schema::new(*b"GNSR", 2, &[INVENTORY, VERSION]);

pub(super) fn generation(tx: &Transaction<'_>) -> Result<u64, Error> {
    let generation = tx
        .query_row(
            "SELECT generation FROM version WHERE singleton = 1",
            [],
            |row| row.get::<_, [u8; 8]>(0),
        )
        .map(u64::from_be_bytes)
        .map_err(|error| Error::sqlite("read-generation", error))?;
    if generation == 0 {
        return Err(Error::fault("generation", Fault::Storage));
    }
    Ok(generation)
}

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<u64, Error> {
    tx.execute(
        "INSERT INTO version VALUES (1, ?1)",
        [INITIAL_GENERATION.to_be_bytes().as_slice()],
    )
    .map_err(|error| Error::sqlite("create-generation", error))?;
    Ok(INITIAL_GENERATION)
}

pub(super) fn advance(tx: &Transaction<'_>, previous: u64) -> Result<u64, Error> {
    let next = previous
        .checked_add(1)
        .ok_or_else(|| Error::fault("generation", Fault::Overflow))?;
    let updated = tx
        .prepare_cached(
            "UPDATE version SET generation = ?1 WHERE singleton = 1 AND generation = ?2",
        )
        .and_then(|mut update| {
            update.execute(params![
                next.to_be_bytes().as_slice(),
                previous.to_be_bytes().as_slice()
            ])
        })
        .map_err(|error| Error::sqlite("advance-generation", error))?;
    if updated != 1 {
        return Err(Error::fault("generation-conflict", Fault::Stale));
    }
    Ok(next)
}
