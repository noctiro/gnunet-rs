//! Private schema and bounded recovery for opaque official blocks.

use super::{Fault, OperationError, Outcome, database, fault, sql_time};
use gnunet_namecache::{BorrowedBlock, Cache, InsertOutcome, Limits};
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{MAX_WIRE_BLOCK_BYTES, QUERY_LEN},
};
use tokio_postgres::{Row, Statement, Transaction, types::FromSql};

const MARKER: &str = "GNUnet Rust NAMECACHE schema v1";
// Bound the wire rows outstanding during recovery independently of the cache.
const RECOVERY_PAGE: usize = 16;

pub(super) async fn initialize(
    db: &Transaction<'_>,
    limits: Limits,
    now: AbsoluteTime,
) -> Result<Outcome<(Cache, Statement, Statement)>, OperationError> {
    let created = check_schema(db).await?;
    let load = db
        .prepare(
            "SELECT CASE WHEN octet_length(query) = 64 THEN query END, expiration, \
                CASE WHEN octet_length(block) <= $2 THEN block END \
         FROM gnunet_rust_namecache_v1.blocks WHERE query > $1 ORDER BY query LIMIT $3",
        )
        .await
        .map_err(|source| database("prepare-recovery", source))?;
    let put = db.prepare(
        "INSERT INTO gnunet_rust_namecache_v1.blocks (query, expiration, block) VALUES ($1, $2, $3) \
         ON CONFLICT (query) DO UPDATE SET expiration = EXCLUDED.expiration, block = EXCLUDED.block \
         WHERE blocks.expiration <= EXCLUDED.expiration",
    ).await.map_err(|source| database("prepare-put", source))?;
    let remove = db
        .prepare("DELETE FROM gnunet_rust_namecache_v1.blocks WHERE query = ANY($1::bytea[])")
        .await
        .map_err(|source| database("prepare-delete", source))?;
    let (cache, expired) = recover(db, &load, limits, now).await?;
    if expired != 0 {
        let count = db
            .execute(
                "DELETE FROM gnunet_rust_namecache_v1.blocks WHERE expiration < $1",
                &[&sql_time(now)],
            )
            .await
            .map_err(|source| database("remove-expired-on-recovery", source))?;
        super::check_count(count, expired)?;
    }

    let initialized = (cache, put, remove);
    Ok(if created || expired != 0 {
        Outcome::Changed(initialized)
    } else {
        Outcome::Unchanged(initialized)
    })
}

async fn recover(
    db: &Transaction<'_>,
    load: &Statement,
    limits: Limits,
    now: AbsoluteTime,
) -> Result<(Cache, usize), OperationError> {
    let mut cache = Cache::new(limits).map_err(|source| fault("recovery-limits", source))?;
    let max_bytes = i32::try_from(limits.block_bytes)
        .map_err(|source| OperationError::new("recovery-limits", source))?;
    let mut after = [0; QUERY_LEN];
    let mut seen = 0;
    let mut expired = 0;
    loop {
        let cursor = if seen == 0 { &[][..] } else { after.as_slice() };
        // Fetch one extra row at the cap to reject an oversized deployment.
        let ask = RECOVERY_PAGE.min(limits.entries.saturating_sub(seen).saturating_add(1));
        let ask_sql =
            i64::try_from(ask).map_err(|source| OperationError::new("recovery-limit", source))?;
        let rows = db
            .query(load, &[&cursor, &max_bytes, &ask_sql])
            .await
            .map_err(|source| database("recover-blocks", source))?;
        let last = rows.len() < ask;
        for row in rows {
            if seen == limits.entries {
                return Err(fault("recovery-entry-capacity", Fault::Capacity));
            }
            seen += 1;
            let key = field::<Option<&[u8]>>(&row, 0)?
                .and_then(|bytes| <[u8; QUERY_LEN]>::try_from(bytes).ok())
                .ok_or_else(|| fault("recovery-query", Fault::Malformed))?;
            let original_expiration = field::<i64>(&row, 1)?;
            let body = field::<Option<&[u8]>>(&row, 2)?
                .ok_or_else(|| fault("recovery-block-capacity", Fault::TooLarge))?;
            let block =
                BorrowedBlock::decode(body).map_err(|source| fault("recovery-block", source))?;
            if block.query() != &key || sql_time(block.expiration()) != original_expiration {
                return Err(fault("recovery-metadata", Fault::Malformed));
            }
            after = key;
            if block.expiration() < now {
                expired += 1;
            } else if cache
                .insert_borrowed(block)
                .map_err(|source| fault("recovery-cache", source))?
                != InsertOutcome::Inserted
            {
                return Err(fault("recovery-duplicate-query", Fault::Conflict));
            }
        }
        if last {
            return Ok((cache, expired));
        }
    }
}

async fn check_schema(db: &Transaction<'_>) -> Result<bool, OperationError> {
    let writable = db
        .query_one(
            "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'",
            &[],
        )
        .await
        .map_err(|source| database("database-writable", source))?;
    if !field::<bool>(&writable, 0)? {
        return Err(fault("database-writable", Fault::Conflict));
    }
    let existing = db.query_opt(
        "SELECT coalesce(c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = n.nspowner \
                 AND NOT c.relrowsecurity AND obj_description(c.oid, 'pg_class') = $1 \
                 AND has_schema_privilege(n.oid, 'USAGE') \
                 AND has_table_privilege(c.oid, 'SELECT') AND has_table_privilege(c.oid, 'INSERT') \
                 AND has_table_privilege(c.oid, 'UPDATE') AND has_table_privilege(c.oid, 'DELETE'), false) \
         FROM pg_namespace AS n LEFT JOIN pg_class AS c ON c.relnamespace = n.oid AND c.relname = 'blocks' \
         WHERE n.nspname = 'gnunet_rust_namecache_v1'",
        &[&MARKER],
    ).await.map_err(|source| database("inspect-schema", source))?;
    if let Some(row) = existing {
        if !field::<bool>(&row, 0)? {
            return Err(fault("schema-identity-or-permissions", Fault::Conflict));
        }
        return Ok(false);
    }
    db.batch_execute(&format!(
        "CREATE SCHEMA gnunet_rust_namecache_v1; \
         CREATE TABLE gnunet_rust_namecache_v1.blocks ( \
             query bytea PRIMARY KEY CHECK (octet_length(query) = {QUERY_LEN}), \
             expiration bigint NOT NULL, \
             block bytea NOT NULL CHECK (octet_length(block) <= {MAX_WIRE_BLOCK_BYTES})); \
         COMMENT ON TABLE gnunet_rust_namecache_v1.blocks IS '{MARKER}'; \
         CREATE INDEX block_expiration ON gnunet_rust_namecache_v1.blocks (expiration)"
    ))
    .await
    .map_err(|source| database("create-schema", source))?;
    Ok(true)
}

fn field<'r, T: FromSql<'r>>(row: &'r Row, index: usize) -> Result<T, OperationError> {
    row.try_get(index)
        .map_err(|source| database("decode-row", source))
}
