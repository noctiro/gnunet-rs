//! A volatile SQLite DATACACHE owned by one blocking worker.

use super::{
    CacheLimits,
    replies::Replies,
    sql_policy::{Usage, proximity},
};
use gnunet_dht::{
    routing::peer_key,
    service::{CacheLookup, CacheRow},
};
use rusqlite::{
    Connection, Error, OptionalExtension, Result, Row, Transaction, config::DbConfig, ffi,
    functions::FunctionFlags, params, types::Type,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[cfg(test)]
mod tests;

const PAGE_BYTES: usize = 4096;
const EVICTION_PAGE: i64 = 128;
const PROGRESS_INTERVAL: i32 = 1024;

const DUPLICATE: &str = "SELECT id, expires, length(path) FROM cache
    WHERE key = ?1 AND kind = ?2 AND hash = ?3 AND payload = ?4";
const INSERT: &str = "INSERT INTO cache
    (key, kind, hash, payload, expires, opts, path, truncated, routing_identity, proximity)
    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
const REFRESH: &str = "UPDATE cache
    SET expires=?2, opts=?3, path=?4, truncated=?5, routing_identity=?6 WHERE id=?1";
const RERANK: &str = "UPDATE cache SET proximity=cache_proximity(?1, key)
    WHERE proximity != cache_proximity(?1, key)";
const VICTIMS: &str = "SELECT id, length(payload), length(path) FROM cache
    WHERE (?1 IS NULL OR id != ?1)
      AND (expires < ?2 OR (proximity, expires) <= (?3, ?4))
      AND (?5 OR (?6 AND length(payload) != 0) OR (?7 AND length(path) != 0))
    ORDER BY (expires >= ?2), CASE WHEN expires >= ?2 THEN proximity ELSE 0 END, expires, id
    LIMIT ?8";

#[derive(Clone, Copy)]
pub(crate) enum Location {
    Memory,
    Temporary,
}

pub(super) struct Sqlite {
    db: Connection,
    limits: CacheLimits,
    stopping: Arc<AtomicBool>,
    usage: Usage,
    anchor: Option<[u8; 64]>,
}

impl Sqlite {
    pub(super) fn open(
        location: Location,
        limits: CacheLimits,
        stopping: Arc<AtomicBool>,
    ) -> Result<Self> {
        check_running(&stopping)?;
        let mut db = match location {
            Location::Memory => Connection::open_in_memory()?,
            // SQLite opens a private temporary primary database for an empty path.
            Location::Temporary => Connection::open("")?,
        };
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        let cancellation = Arc::clone(&stopping);
        db.progress_handler(
            PROGRESS_INTERVAL,
            Some(move || cancellation.load(Ordering::Relaxed)),
        )?;
        let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
        db.create_scalar_function("cache_xor", 2, flags, |ctx| {
            let mut xor = ctx.get::<[u8; 64]>(0)?;
            for (slot, other) in xor.iter_mut().zip(ctx.get::<[u8; 64]>(1)?) {
                *slot ^= other;
            }
            Ok(xor)
        })?;
        db.create_scalar_function("cache_proximity", 2, flags, |ctx| {
            Ok(proximity(&ctx.get(0)?, &ctx.get(1)?))
        })?;
        db.pragma_update(None, "page_size", PAGE_BYTES as i64)?;
        // A refused offer must still roll back any evictions in its transaction.
        db.pragma_update(None, "synchronous", "OFF")?;
        if matches!(location, Location::Temporary) {
            db.pragma_update(None, "temp_store", "FILE")?;
            db.pragma_update(None, "cache_size", -512)?;
        }
        db.pragma_update(None, "max_page_count", physical_pages(limits))?;
        db.execute_batch(include_str!("sqlite/schema.sql"))?;
        Ok(Self {
            db,
            limits,
            stopping,
            usage: Usage::default(),
            anchor: None,
        })
    }

    pub(super) fn close(self) -> Result<()> {
        self.db.close().map_err(|(_, error)| error)
    }

    pub(super) fn store(
        &mut self,
        row: &CacheRow<impl AsRef<[u8]>>,
        now: u64,
        identity: [u8; 32],
    ) -> Result<bool> {
        check_running(&self.stopping)?;
        let (payload, path) = (row.payload.as_ref().len(), row.put_path.len());
        let offered = charge(Usage::default(), payload, path)?;
        if row.kind == 0
            || row.expiration < now
            || !self.limits.valid_lengths(payload, path)
            || !offered.fits(self.limits)
        {
            return Ok(false);
        }

        let anchor = peer_key(&identity);
        if self.anchor != Some(anchor) {
            if self.usage.records != 0 {
                self.db
                    .prepare_cached(RERANK)?
                    .execute([anchor.as_slice()])?;
            }
            self.anchor = Some(anchor);
        }
        let rank = Rank {
            now: encode_time(now),
            expiry: encode_time(row.expiration),
            proximity: proximity(&anchor, &row.key),
        };
        let tx = self.db.transaction()?;
        let old = existing(&tx, row)?;
        if old.as_ref().is_some_and(|old| old.expiry >= rank.expiry) {
            return Ok(true);
        }
        let before = match &old {
            Some(old) => release(self.usage, payload, old.path)?,
            None => self.usage,
        };
        let mut used = charge(before, payload, path)?;
        if !evict(&tx, &mut used, self.limits, old.as_ref(), rank)? {
            return Ok(false);
        }
        write_row(&tx, row, old, rank)?;
        tx.commit()?;
        self.usage = used;
        Ok(true)
    }

    pub(super) fn lookup(&self, query: CacheLookup) -> Result<Vec<CacheRow>> {
        check_running(&self.stopping)?;
        let mut batch = Replies::new(self.limits);
        let Some(data_limit) = batch.data_limit().filter(|_| self.usage.records != 0) else {
            return Ok(Vec::new());
        };
        let mut exact = self.db.prepare_cached(include_str!("sqlite/exact.sql"))?;
        if query.approximate {
            let mut nearest = self.db.prepare_cached(include_str!("sqlite/nearest.sql"))?;
            let mut keys = nearest.query(params![
                query.key.as_slice(),
                query.kind,
                encode_time(query.now),
                size_bound(data_limit),
                size_bound(self.limits.approximate_keys.min(self.usage.records)),
            ])?;
            while let Some(row) = keys.next()? {
                check_running(&self.stopping)?;
                let key = row.get(0)?;
                batch.read_key(&mut exact, &key, query, &self.stopping)?;
                if batch.data_limit().is_none() {
                    break;
                }
            }
        } else {
            batch.read_key(&mut exact, &query.key, query, &self.stopping)?;
        }
        Ok(batch.into_rows())
    }
}

fn check_running(stopping: &AtomicBool) -> Result<()> {
    if stopping.load(Ordering::Relaxed) {
        return Err(Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_INTERRUPT),
            None,
        ));
    }
    Ok(())
}

// Flipping the high bit preserves unsigned GNUnet ordering in SQL INTEGERs,
// including GNUnet's all-ones forever time.
const fn encode_time(value: u64) -> i64 {
    value.cast_signed() ^ i64::MIN
}

const fn decode_time(value: i64) -> u64 {
    (value ^ i64::MIN).cast_unsigned()
}

fn size_bound(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn physical_pages(limits: CacheLimits) -> i64 {
    // Leave room for B-tree splits, partial BLOB pages and all four indexes.
    // The logical DHT quotas remain the offer-admission policy.
    let blob_pages = limits
        .payload_bytes
        .saturating_add(limits.path_bytes)
        .div_ceil(PAGE_BYTES);
    let metadata_pages = limits.records.saturating_add(1).saturating_mul(8);
    let pages = blob_pages
        .saturating_mul(2)
        .saturating_add(metadata_pages)
        .saturating_add(16);
    const MAX_SQLITE_PAGES: i64 = u32::MAX as i64 - 1;
    size_bound(pages).min(MAX_SQLITE_PAGES)
}

fn charge(usage: Usage, payload: usize, path: usize) -> Result<Usage> {
    usage.charge(payload, path).map_err(|_| Error::InvalidQuery)
}

fn release(usage: Usage, payload: usize, path: usize) -> Result<Usage> {
    usage
        .release(payload, path)
        .map_err(|_| Error::InvalidQuery)
}

struct Existing {
    id: i64,
    expiry: i64,
    path: usize,
}

fn existing(tx: &Transaction<'_>, row: &CacheRow<impl AsRef<[u8]>>) -> Result<Option<Existing>> {
    tx.prepare_cached(DUPLICATE)?
        .query_row(
            params![
                row.key.as_slice(),
                row.kind,
                row.hash.as_slice(),
                row.payload.as_ref()
            ],
            |found| {
                Ok(Existing {
                    id: found.get(0)?,
                    expiry: found.get(1)?,
                    path: length(found, 2)?,
                })
            },
        )
        .optional()
}

#[derive(Clone, Copy)]
struct Rank {
    now: i64,
    expiry: i64,
    proximity: i16,
}

fn evict(
    tx: &Transaction<'_>,
    used: &mut Usage,
    limits: CacheLimits,
    old: Option<&Existing>,
    rank: Rank,
) -> Result<bool> {
    if used.fits(limits) {
        return Ok(true);
    }
    let mut select = tx.prepare_cached(VICTIMS)?;
    let mut delete = tx.prepare_cached("DELETE FROM cache WHERE id=?1")?;
    while !used.fits(limits) {
        let mut selected = [0; EVICTION_PAGE as usize];
        let mut count = 0;
        {
            let mut rows = select.query(params![
                old.map(|old| old.id),
                rank.now,
                rank.proximity,
                rank.expiry,
                used.records > limits.records,
                used.payload > limits.payload_bytes,
                used.path > limits.path_bytes,
                EVICTION_PAGE,
            ])?;
            while let Some(row) = rows.next()? {
                let payload = length(row, 1)?;
                let path = length(row, 2)?;
                if used.records > limits.records
                    || (used.payload > limits.payload_bytes && payload != 0)
                    || (used.path > limits.path_bytes && path != 0)
                {
                    *used = release(*used, payload, path)?;
                    selected[count] = row.get::<_, i64>(0)?;
                    count += 1;
                }
                if used.fits(limits) {
                    break;
                }
            }
        }
        if count == 0 {
            return Ok(false);
        }
        for id in &selected[..count] {
            if delete.execute([id])? != 1 {
                return Err(Error::InvalidQuery);
            }
        }
    }
    Ok(true)
}

fn write_row(
    tx: &Transaction<'_>,
    row: &CacheRow<impl AsRef<[u8]>>,
    old: Option<Existing>,
    rank: Rank,
) -> Result<()> {
    let truncated = row.truncated_peer.as_ref();
    let identity = row.routing_identity.as_ref();
    let changed = if let Some(old) = old {
        tx.prepare_cached(REFRESH)?.execute(params![
            old.id,
            rank.expiry,
            row.options,
            row.put_path,
            truncated,
            identity,
        ])?
    } else {
        tx.prepare_cached(INSERT)?.execute(params![
            row.key.as_slice(),
            row.kind,
            row.hash.as_slice(),
            row.payload.as_ref(),
            rank.expiry,
            row.options,
            row.put_path,
            truncated,
            identity,
            rank.proximity,
        ])?
    };
    if changed != 1 {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

impl Replies {
    fn read_key(
        &mut self,
        exact: &mut rusqlite::Statement<'_>,
        key: &[u8; 64],
        query: CacheLookup,
        stopping: &AtomicBool,
    ) -> Result<()> {
        let Some(data_limit) = self.data_limit() else {
            return Ok(());
        };
        let mut rows = exact.query(params![
            key.as_slice(),
            query.kind,
            encode_time(query.now),
            size_bound(data_limit),
            size_bound(self.row_limit()),
        ])?;
        while let Some(row) = rows.next()? {
            check_running(stopping)?;
            self.try_push(
                blob(row, 5)?,
                blob(row, 6)?,
                row.get(7)?,
                |_| Error::InvalidQuery,
                |body| {
                    Ok(CacheRow {
                        key: row.get(0)?,
                        kind: row.get(1)?,
                        options: row.get(2)?,
                        expiration: decode_time(row.get(3)?),
                        hash: row.get(4)?,
                        payload: body.payload,
                        put_path: body.put_path,
                        truncated_peer: body.truncated_peer,
                        routing_identity: row.get(8)?,
                    })
                },
            )?;
            if self.data_limit().is_none() {
                break;
            }
        }
        Ok(())
    }
}

fn blob<'a>(row: &'a Row<'_>, i: usize) -> Result<&'a [u8]> {
    row.get_ref(i)?
        .as_blob()
        .map_err(|source| Error::FromSqlConversionFailure(i, Type::Blob, Box::new(source)))
}

fn length(row: &Row<'_>, index: usize) -> Result<usize> {
    let value = row.get::<_, i64>(index)?;
    usize::try_from(value).map_err(|_| Error::IntegralValueOutOfRange(index, value))
}
