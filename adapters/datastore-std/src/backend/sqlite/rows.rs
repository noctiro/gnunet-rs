//! Metadata-only recovery, checked BLOB reads and bounded original mutations.

use super::super::{Mutation, Stored, rows::Rows};
use gnunet_datastore::backend::{Meta, Usage};
use gnunet_sqlite_host::{Error, Exclusive};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{AbsoluteTime, datastore::MAX_VALUE_BYTES};
use rusqlite::{Connection, Row, Transaction, params, types::ValueRef};
use sha2::{Digest, Sha256};

const INSERT: &str = "INSERT INTO datastore_rows
    (uid, key, digest, kind, priority, anonymity, replication, expiration, value)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
const UPDATE: &str = "UPDATE datastore_rows
    SET priority = ?1, replication = ?2, expiration = ?3 WHERE uid = ?4";
const DELETE: &str = "DELETE FROM datastore_rows WHERE uid = ?1";

pub(super) fn load(
    db: &Connection,
    highwater: u64,
    maximum: usize,
) -> Result<(Rows, Usage), Error> {
    let error = |cause| Error::sqlite("recover-rows", cause);
    let mut statement = db
        .prepare(
            "SELECT uid, key, digest, kind, priority, anonymity, replication, expiration,
                length(value) FROM datastore_rows ORDER BY uid",
        )
        .map_err(error)?;
    let mut found = statement.query([]).map_err(error)?;
    let mut rows = Rows::default();
    let mut usage = Usage::default();
    let mut last = 0;
    while let Some(row) = found.next().map_err(error)? {
        if rows.len() == maximum {
            return Err(Error::fault("record-capacity", Fault::Capacity));
        }
        let record = decode(row).map_err(error)?;
        if !record.valid_for(highwater) || record.meta.uid <= last {
            return Err(Error::fault("row-shape", Fault::Malformed));
        }
        last = record.meta.uid;
        usage.entries += 1;
        usage.value_bytes = usage
            .value_bytes
            .checked_add(record.len)
            .ok_or_else(|| Error::fault("usage", Fault::Overflow))?;
        rows.prepare_append(record)
            .map_err(|_| Error::fault("recover-index", Fault::Capacity))?
            .publish();
    }
    usage
        .charged()
        .map_err(|cause| Error::fault("usage", cause))?;
    Ok((rows, usage))
}

fn decode(row: &Row<'_>) -> rusqlite::Result<Stored> {
    Ok(Stored {
        meta: Meta {
            uid: u64::from_be_bytes(row.get(0)?),
            key: row.get(1)?,
            kind: row.get(3)?,
            priority: row.get(4)?,
            anonymity: row.get(5)?,
            replication: row.get(6)?,
            expiration: AbsoluteTime::from_micros(u64::from_be_bytes(row.get(7)?)),
        },
        digest: row.get(2)?,
        len: u64::from(row.get::<_, u32>(8)?),
    })
}

pub(super) fn with_body<T>(
    db: &Exclusive,
    record: &Stored,
    consume: impl FnOnce(&[u8]) -> T,
) -> Result<T, Error> {
    db.query_row(
        "SELECT value FROM datastore_rows WHERE uid = ?1",
        [record.meta.uid.to_be_bytes().as_slice()],
        |raw| {
            let bytes = raw
                .get_ref(0)
                .map_err(|error| Error::sqlite("read-value", error))?;
            let ValueRef::Blob(value) = bytes else {
                return Err(Error::fault("read-value-type", Fault::Malformed));
            };
            if value.len() > MAX_VALUE_BYTES
                || value.len() as u64 != record.len
                || Sha256::digest(value).as_slice() != record.digest
            {
                return Err(Error::fault("read-value-integrity", Fault::Malformed));
            }
            Ok(consume(value))
        },
    )?
    .ok_or_else(|| Error::fault("read-value", Fault::Conflict))
}

pub(super) enum Write<'a> {
    Clear,
    Rows {
        upsert: Option<Upsert<'a>>,
        deletes: &'a [u64],
    },
}

pub(super) enum Upsert<'a> {
    Insert { row: &'a Stored, value: &'a [u8] },
    Update(&'a Stored),
}

impl<'a> Write<'a> {
    pub(super) fn prepare(
        mutation: Mutation<'a>,
        new: Option<&'a Stored>,
        value: Option<&'a [u8]>,
    ) -> Result<Self, Error> {
        let upsert = match (mutation, new, value) {
            (Mutation::Clear, None, None) => return Ok(Self::Clear),
            (Mutation::Batch { upsert, .. }, None, None) => upsert.map(Upsert::Update),
            (Mutation::Batch { .. }, Some(row), Some(value)) if row.len == value.len() as u64 => {
                Some(Upsert::Insert { row, value })
            }
            _ => return Err(Error::fault("transaction-value", Fault::InvalidInput)),
        };
        Ok(Self::Rows {
            upsert,
            deletes: mutation.deletes(),
        })
    }

    pub(super) fn apply(self, tx: &Transaction<'_>) -> Result<(), Error> {
        let Self::Rows { upsert, deletes } = self else {
            tx.execute("DELETE FROM datastore_rows", [])
                .map_err(|error| Error::sqlite("clear", error))?;
            return Ok(());
        };
        if let Some(upsert) = upsert {
            let changed = match upsert {
                Upsert::Insert { row, value } => tx
                    .prepare_cached(INSERT)
                    .and_then(|mut statement| {
                        statement.execute(params![
                            row.meta.uid.to_be_bytes().as_slice(),
                            row.meta.key.as_slice(),
                            row.digest.as_slice(),
                            row.meta.kind,
                            row.meta.priority,
                            row.meta.anonymity,
                            row.meta.replication,
                            row.meta.expiration.as_micros().to_be_bytes().as_slice(),
                            value,
                        ])
                    })
                    .map_err(|error| Error::sqlite("insert", error))?,
                Upsert::Update(row) => tx
                    .prepare_cached(UPDATE)
                    .and_then(|mut statement| {
                        statement.execute(params![
                            row.meta.priority,
                            row.meta.replication,
                            row.meta.expiration.as_micros().to_be_bytes().as_slice(),
                            row.meta.uid.to_be_bytes().as_slice(),
                        ])
                    })
                    .map_err(|error| Error::sqlite("update", error))?,
            };
            exactly_one(changed)?;
        }
        if !deletes.is_empty() {
            let error = |cause| Error::sqlite("delete", cause);
            let mut statement = tx.prepare_cached(DELETE).map_err(error)?;
            for uid in deletes {
                exactly_one(
                    statement
                        .execute([uid.to_be_bytes().as_slice()])
                        .map_err(error)?,
                )?;
            }
        }
        Ok(())
    }
}

fn exactly_one(changed: usize) -> Result<(), Error> {
    if changed == 1 {
        Ok(())
    } else {
        Err(Error::fault("affected-rows", Fault::Conflict))
    }
}
