//! Private relational format, ordered UIDs and bounded catalog recovery.

use super::{Catalog, Error, Fault, Limits, execute};
use crate::backend::catalog::Recovery;
use gnunet_peerstore::Record;
use gnunet_sqlite_host::{Schema, SchemaPolicy, SchemaState};
use rusqlite::{Row, Transaction, params, types::ValueRef};

const RECORDS: &str = "CREATE TABLE records (
    uid BLOB PRIMARY KEY CHECK (length(uid) = 8),
    peer BLOB NOT NULL CHECK (length(peer) = 32),
    subsystem BLOB NOT NULL,
    key BLOB NOT NULL,
    expiry BLOB NOT NULL CHECK (length(expiry) = 8),
    value BLOB NOT NULL
) STRICT, WITHOUT ROWID";
const VERSION: &str = "CREATE TABLE version (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence BLOB NOT NULL CHECK (length(sequence) = 8)
) STRICT, WITHOUT ROWID";
const IDX_IDENTITY: &str = "CREATE INDEX by_identity ON records (peer, subsystem, key)";
const IDX_EXPIRY: &str = "CREATE INDEX by_expiry ON records (expiry)";
const SCHEMA: Schema = Schema::new(*b"GPSR", 1, &[RECORDS, VERSION, IDX_IDENTITY, IDX_EXPIRY]);

pub(super) fn recover(tx: &Transaction<'_>, limits: Limits) -> Result<(Catalog, u64), Error> {
    match SCHEMA.ensure(tx, SchemaPolicy::Initialize)? {
        SchemaState::Created => {
            tx.execute(
                "INSERT INTO version VALUES (1, ?1)",
                [0_u64.to_be_bytes().as_slice()],
            )
            .map_err(|error| Error::sqlite("initialize-sequence", error))?;
        }
        SchemaState::Present => {}
        SchemaState::Vacant => return Err(Error::fault("schema", Fault::Storage)),
    }
    limit_pages(tx, limits)?;
    let sequence = tx
        .query_row(
            "SELECT sequence FROM version WHERE singleton = 1",
            [],
            |row| row.get::<_, [u8; 8]>(0),
        )
        .map(u64::from_be_bytes)
        .map_err(|error| Error::sqlite("load-sequence", error))?;
    let read = |error| Error::sqlite("load-rows", error);
    let mut query = tx
        .prepare("SELECT uid, peer, subsystem, key, expiry, value FROM records ORDER BY uid")
        .map_err(read)?;
    let mut cursor = query.query([]).map_err(read)?;
    let mut recovery = Recovery::new(limits.records, limits.live_bytes);
    while let Some(row) = cursor.next().map_err(read)? {
        let uid = u64::from_be_bytes(row.get::<_, [u8; 8]>(0).map_err(read)?);
        if uid == 0 || uid > sequence {
            return Err(Error::fault("row-sequence", Fault::Storage));
        }
        recovery
            .restore_record(
                uid,
                Record {
                    peer: row.get(1).map_err(read)?,
                    subsystem: Some(blob(row, 2)?),
                    key: Some(blob(row, 3)?),
                    expiry: u64::from_be_bytes(row.get::<_, [u8; 8]>(4).map_err(read)?),
                    value: blob(row, 5)?,
                },
            )
            .map_err(|error| Error::fault("row-catalog", error))?;
    }
    let catalog = recovery
        .finish()
        .map_err(|error| Error::fault("catalog-index", error))?;
    Ok((catalog, sequence))
}

fn blob<'a>(row: &'a Row<'_>, index: usize) -> Result<&'a [u8], Error> {
    match row
        .get_ref(index)
        .map_err(|error| Error::sqlite("row-field", error))?
    {
        ValueRef::Blob(bytes) => Ok(bytes),
        _ => Err(Error::fault("row-field", Fault::Storage)),
    }
}

fn limit_pages(tx: &Transaction<'_>, limits: Limits) -> Result<(), Error> {
    // Allow index copies, free space due to splits, and overflow page fragments.
    gnunet_sqlite_host::limit_pages(
        tx,
        limits.live_bytes.saturating_mul(4),
        limits.records.saturating_mul(6).saturating_add(16),
    )
}

pub(super) fn advance(tx: &Transaction<'_>, previous: u64, next: u64) -> Result<(), Error> {
    execute(
        tx,
        "UPDATE version SET sequence = ?1 WHERE singleton = 1 AND sequence = ?2",
        params![
            next.to_be_bytes().as_slice(),
            previous.to_be_bytes().as_slice()
        ],
        1,
    )
}
