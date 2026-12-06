//! Streamed recovery and physical mutations over checked NAMESTORE rows.

use super::{Error, Fault};
use crate::database::sql_rows::{Fields, Mutation, Recovery};
use gnunet_namestore::{ChangeKind, Changed, Limits, Row};
use rusqlite::{Transaction, params, types::ValueRef};
use std::num::NonZeroU64;

const SELECT: &str = "SELECT serial, zone_key, label, record_count, records, hint, withdrawal
    FROM inventory ORDER BY serial";
const DELETE: &str = "DELETE FROM inventory WHERE serial = ?1 AND zone_key = ?2 AND label = ?3";
const INSERT: &str =
    "INSERT INTO inventory (serial, zone_key, label, record_count, records, hint, withdrawal)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
const UPDATE: &str =
    "UPDATE inventory SET serial = ?1, record_count = ?4, records = ?5, hint = ?6, withdrawal = ?7
    WHERE zone_key = ?2 AND label = ?3 AND serial = ?8";
const HINT: &str = "UPDATE inventory SET hint = ?4
    WHERE serial = ?1 AND zone_key = ?2 AND label = ?3 AND hint IS ?5";

pub(super) fn load(tx: &Transaction<'_>, limits: Limits) -> Result<Vec<Row>, Error> {
    let read = |error| Error::sqlite("load-rows", error);
    let mut query = tx.prepare(SELECT).map_err(read)?;
    let mut cursor = query.query([]).map_err(read)?;
    let mut recovery = Recovery::new(limits);
    let mut loaded = Vec::new();
    while let Some(row) = cursor.next().map_err(read)? {
        let hint = match row.get_ref(5).map_err(read)? {
            ValueRef::Null => None,
            ValueRef::Blob(bytes) => Some(bytes),
            _ => return Err(Error::fault("row-hint", Fault::Storage)),
        };
        let withdrawal = row
            .get::<_, Option<[u8; 8]>>(6)
            .map_err(read)?
            .map(|bytes| {
                NonZeroU64::new(u64::from_be_bytes(bytes))
                    .ok_or_else(|| Error::fault("row-withdrawal", Fault::Storage))
            })
            .transpose()?;
        let fields = Fields {
            serial: u64::from_be_bytes(row.get::<_, [u8; 8]>(0).map_err(read)?),
            key: blob(row, 1)?,
            label: blob(row, 2)?,
            count: row.get::<_, u16>(3).map_err(read)?,
            records: blob(row, 4)?,
            hint,
            withdrawal,
        };
        let decoded = recovery
            .decode(fields)
            .map_err(|error| Error::fault("row-format", error))?;
        if loaded.len() == loaded.capacity() {
            let additional = (limits.rows - loaded.len()).min(loaded.len().max(1));
            loaded
                .try_reserve_exact(additional)
                .map_err(|_| Error::fault("reserve-rows", Fault::Capacity))?;
        }
        loaded.push(decoded);
    }
    Ok(loaded)
}

fn blob<'a>(row: &'a rusqlite::Row<'_>, column: usize) -> Result<&'a [u8], Error> {
    match row
        .get_ref(column)
        .map_err(|error| Error::sqlite("row-field", error))?
    {
        ValueRef::Blob(bytes) => Ok(bytes),
        _ => Err(Error::fault("row-field", Fault::Storage)),
    }
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    kind: ChangeKind,
    change: Changed<'_>,
) -> Result<(), Error> {
    let zone = change.zone.secret().expose_serialized();
    let label = change.label;
    let operation = Mutation::from_change(kind, &change)
        .map_err(|error| Error::fault("mutation-plan", error))?;
    let affected = match operation {
        Mutation::Delete(before) => tx.prepare_cached(DELETE).and_then(|mut stmt| {
            stmt.execute(params![
                before.serial().to_be_bytes().as_slice(),
                zone,
                label
            ])
        }),
        Mutation::Insert(after) => tx.prepare_cached(INSERT).and_then(|mut stmt| {
            let withdrawal = after.withdrawal().map(|value| value.get().to_be_bytes());
            stmt.execute(params![
                after.serial().to_be_bytes().as_slice(),
                zone,
                label,
                after.records().count(),
                after.records().serialized(),
                after.hint(),
                withdrawal.as_ref().map(|bytes| bytes.as_slice()),
            ])
        }),
        Mutation::Update { before, after } => tx.prepare_cached(UPDATE).and_then(|mut stmt| {
            let withdrawal = after.withdrawal().map(|value| value.get().to_be_bytes());
            stmt.execute(params![
                after.serial().to_be_bytes().as_slice(),
                zone,
                label,
                after.records().count(),
                after.records().serialized(),
                after.hint(),
                withdrawal.as_ref().map(|bytes| bytes.as_slice()),
                before.serial().to_be_bytes().as_slice(),
            ])
        }),
        Mutation::Hint { before, after } => tx.prepare_cached(HINT).and_then(|mut stmt| {
            stmt.execute(params![
                after.serial().to_be_bytes().as_slice(),
                zone,
                label,
                after.hint(),
                before.hint(),
            ])
        }),
    }
    .map_err(|error| Error::sqlite("write-row", error))?;
    if affected != 1 {
        return Err(Error::fault("row-conflict", Fault::Stale));
    }
    Ok(())
}
