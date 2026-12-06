//! Checked PostgreSQL row mapping under one leased authority.

use super::{Error, Fault};
use crate::database::sql_rows::{Fields, Mutation, Recovery};
use gnunet_namestore::{ChangeKind, Changed, Limits, Row};
use gnunet_postgres_host::bigint::{decode_u64, encode_u64};
use std::num::NonZeroU64;
use tokio_postgres::{Statement, Transaction};

const COUNT: &str =
    "SELECT count(*) FROM (SELECT 1 FROM gnunet_rust_namestore_v1.rows LIMIT $1) AS bounded";
// Reject oversized values without transferring their bytes to the driver.
const LOOKUP: &str = "SELECT serial, \
    CASE WHEN octet_length(zone_key) = 36 THEN zone_key END, \
    CASE WHEN octet_length(label) <= $3 THEN label END, \
    record_count, \
    CASE WHEN octet_length(record_data) <= $4 THEN record_data END, \
    CASE WHEN octet_length(editor_hint) <= $5 THEN editor_hint END, \
    editor_hint IS NULL OR octet_length(editor_hint) <= $5, withdrawal \
    FROM gnunet_rust_namestore_v1.rows WHERE serial > $1 ORDER BY serial LIMIT $2";
const DELETE: &str = "DELETE FROM gnunet_rust_namestore_v1.rows \
    WHERE serial = $1 AND zone_key = $2 AND label = $3";
const INSERT: &str = "INSERT INTO gnunet_rust_namestore_v1.rows \
    (serial, zone_key, label, record_count, record_data, editor_hint, withdrawal) \
    VALUES ($1, $2, $3, $4, $5, $6, $7)";
const UPDATE: &str = "UPDATE gnunet_rust_namestore_v1.rows \
    SET serial = $1, record_count = $4, record_data = $5, editor_hint = $6, withdrawal = $7 \
    WHERE zone_key = $2 AND label = $3 AND serial = $8";
const HINT: &str = "UPDATE gnunet_rust_namestore_v1.rows SET editor_hint = $4 \
    WHERE serial = $1 AND zone_key = $2 AND label = $3 AND editor_hint IS NOT DISTINCT FROM $5";
const PRIVILEGES: &str = "SELECT pg_catalog.has_schema_privilege('gnunet_rust_namestore_v1', 'USAGE') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.version', 'SELECT') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.version', 'UPDATE') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.rows', 'SELECT') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.rows', 'INSERT') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.rows', 'UPDATE') \
    AND pg_catalog.has_table_privilege('gnunet_rust_namestore_v1.rows', 'DELETE')";

// Even if every record payload and hint is at its canonical maximum, one
// batch represents only a small fraction of the inventory's memory budget.
const RECOVERY_BATCH: usize = 8;

pub(super) struct Statements {
    delete: Statement,
    insert: Statement,
    update: Statement,
    hint: Statement,
}

pub(super) async fn prepare(db: &Transaction<'_>) -> Result<Statements, Error> {
    let write = db
        .query_one(PRIVILEGES, &[])
        .await
        .map_err(|error| Error::database("check-permissions", error))?
        .try_get::<_, bool>(0)
        .map_err(|error| Error::database("permission-result", error))?;
    if !write {
        return Err(Error::new("write-permissions", Fault::PermissionDenied));
    }
    // Verify columns and types before the service advertises ready.
    Ok(Statements {
        delete: statement(db, DELETE).await?,
        insert: statement(db, INSERT).await?,
        update: statement(db, UPDATE).await?,
        hint: statement(db, HINT).await?,
    })
}

async fn statement(db: &Transaction<'_>, sql: &str) -> Result<Statement, Error> {
    db.prepare(sql)
        .await
        .map_err(|error| Error::database("prepare-row", error))
}

pub(super) async fn load(db: &Transaction<'_>, limits: Limits) -> Result<Vec<Row>, Error> {
    let integer = |value| i32::try_from(value).map_err(|error| Error::new("row-limit", error));
    let maximum = i64::from(integer(limits.rows)?) + 1;
    let count = db
        .query_one(COUNT, &[&maximum])
        .await
        .map_err(|error| Error::database("count-rows", error))?
        .try_get::<_, i64>(0)
        .map_err(|error| Error::database("row-count", error))?;
    let count = usize::try_from(count).map_err(|error| Error::new("row-count", error))?;
    if count > limits.rows {
        return Err(Error::new("row-limit", Fault::Capacity));
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(count)
        .map_err(|error| Error::new("reserve-rows", error))?;
    if count == 0 {
        return Ok(rows);
    }
    let query = statement(db, LOOKUP).await?;
    let mut serial = encode_u64(0);
    let mut recovery = Recovery::new(limits);
    let label_bytes = integer(limits.label_bytes)?;
    let record_bytes = integer(limits.record_bytes)?;
    let hint_bytes = integer(limits.hint_bytes)?;
    while rows.len() < count {
        let capacity = (count - rows.len()).min(RECOVERY_BATCH);
        let limit = i64::from(integer(capacity)?);
        let page = db
            .query(
                &query,
                &[&serial, &limit, &label_bytes, &record_bytes, &hint_bytes],
            )
            .await
            .map_err(|error| Error::database("load-rows", error))?;
        if page.len() != capacity {
            return Err(Error::new("row-count", Fault::Storage));
        }
        for row in &page {
            let loaded = decode(row, &mut recovery)?;
            serial = encode_u64(loaded.serial());
            rows.push(loaded);
        }
    }
    Ok(rows)
}

fn decode(row: &tokio_postgres::Row, recovery: &mut Recovery) -> Result<Row, Error> {
    let field = |error| Error::database("row-field", error);
    let serial = decode_u64(row.try_get::<_, i64>(0).map_err(field)?);
    let key = row.try_get::<_, &[u8]>(1).map_err(field)?;
    let label = row.try_get::<_, &[u8]>(2).map_err(field)?;
    let count = row.try_get::<_, i32>(3).map_err(field)?;
    let records = row.try_get::<_, &[u8]>(4).map_err(field)?;
    let hint = row.try_get::<_, Option<&[u8]>>(5).map_err(field)?;
    if !row.try_get::<_, bool>(6).map_err(field)? {
        return Err(Error::new("hint-size", Fault::Capacity));
    }
    let withdrawal = row
        .try_get::<_, Option<i64>>(7)
        .map_err(field)?
        .map(|value| {
            NonZeroU64::new(decode_u64(value))
                .ok_or_else(|| Error::new("row-withdrawal", Fault::Storage))
        })
        .transpose()?;
    let count = u16::try_from(count).map_err(|error| Error::new("record-count", error))?;
    recovery
        .decode(Fields {
            serial,
            key,
            label,
            count,
            records,
            hint,
            withdrawal,
        })
        .map_err(|error| Error::new("row-format", error))
}

pub(super) async fn apply(
    db: &Transaction<'_>,
    statements: &Statements,
    kind: ChangeKind,
    row: Changed<'_>,
) -> Result<(), Error> {
    let zone: &[u8] = row.zone.secret().expose_serialized();
    let label = row.label;
    let operation =
        Mutation::from_change(kind, &row).map_err(|error| Error::new("mutation-plan", error))?;
    let affected = match operation {
        Mutation::Delete(before) => {
            db.execute(
                &statements.delete,
                &[&encode_u64(before.serial()), &zone, &label],
            )
            .await
        }
        Mutation::Insert(after) => {
            db.execute(
                &statements.insert,
                &[
                    &encode_u64(after.serial()),
                    &zone,
                    &label,
                    &i32::from(after.records().count()),
                    &after.records().serialized(),
                    &after.hint(),
                    &after.withdrawal().map(|value| encode_u64(value.get())),
                ],
            )
            .await
        }
        Mutation::Update { before, after } => {
            db.execute(
                &statements.update,
                &[
                    &encode_u64(after.serial()),
                    &zone,
                    &label,
                    &i32::from(after.records().count()),
                    &after.records().serialized(),
                    &after.hint(),
                    &after.withdrawal().map(|value| encode_u64(value.get())),
                    &encode_u64(before.serial()),
                ],
            )
            .await
        }
        Mutation::Hint { before, after } => {
            db.execute(
                &statements.hint,
                &[
                    &encode_u64(after.serial()),
                    &zone,
                    &label,
                    &after.hint(),
                    &before.hint(),
                ],
            )
            .await
        }
    }
    .map_err(|error| Error::database("write-row", error))?;
    if affected != 1 {
        return Err(Error::new("row-conflict", Fault::Stale));
    }
    Ok(())
}
