//! Connection-local DATACACHE storage. Losing the owner loses the cache.

use super::{
    CacheLimits,
    sql_policy::{PROXIMITY_CAP, Usage, proximity},
};
use gnunet_dht::{routing::peer_key, service::CacheRow};
use gnunet_postgres_host::{
    OperationError, Outcome, Session, Settings,
    bigint::{decode_u64, encode_u64},
};
use gnunet_types::Error;
use std::pin::pin;
use tokio_postgres::{Row, Statement, Transaction};

mod lookup;
#[cfg(test)]
mod tests;

const EVICTION_PAGE: i64 = 128;
// Expired temporary tuples cannot be reclaimed by autovacuum. Keep both
// tiny-row and large-TOAST churn bounded between owner-driven vacuums.
const VACUUM_ROWS: usize = 1024;
const VACUUM_BYTES: usize = 8 * 1024 * 1024;

const DUPLICATE: &str = "SELECT id, expires, octet_length(path) FROM pg_temp.gnunet_dht_cache
     WHERE key = $1 AND kind = $2 AND hash = $3 AND payload = $4";
const INSERT: &str = "INSERT INTO pg_temp.gnunet_dht_cache
         (key, kind, hash, payload, expires, opts, path, truncated, routing_identity, proximity)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";
const REFRESH: &str = "UPDATE pg_temp.gnunet_dht_cache
     SET expires=$2, opts=$3, path=$4, truncated=$5, routing_identity=$6
     WHERE id=$1";
const RANK: &str = "WITH ranks AS (
         SELECT id, least($2::SMALLINT,
                 coalesce(nullif(strpos((('x' || encode(key, 'hex'))::BIT(512)
                   # ('x' || encode($1::BYTEA, 'hex'))::BIT(512))::TEXT, '1'), 0) - 1, 512)
               ) AS rank
         FROM pg_temp.gnunet_dht_cache
     )
     UPDATE pg_temp.gnunet_dht_cache c SET proximity=r.rank
     FROM ranks r WHERE c.id=r.id AND c.proximity != r.rank";
// Expired candidates all have the same bucket. For live candidates, the new
// row cannot displace a closer or longer-lived one (but it wins equal rank).
const VICTIMS: &str = "SELECT id, octet_length(payload), octet_length(path)
     FROM pg_temp.gnunet_dht_cache
     WHERE ($1::BIGINT IS NULL OR id != $1)
       AND (expires < $2 OR (proximity, expires) <= ($3, $4))
       AND ($5 OR ($6 AND octet_length(payload) != 0) OR ($7 AND octet_length(path) != 0))
     ORDER BY (expires >= $2), CASE WHEN expires >= $2 THEN proximity ELSE 0 END, expires, id
     LIMIT $8";
const DELETE: &str = "DELETE FROM pg_temp.gnunet_dht_cache WHERE id=ANY($1)";

struct Queries {
    lookup: lookup::Queries,
    duplicate: Statement,
    insert: Statement,
    refresh: Statement,
    rank: Statement,
    victims: Statement,
    delete: Statement,
}

impl Queries {
    async fn initialize(db: &Transaction<'_>) -> Result<Outcome<Self>, OperationError> {
        db.batch_execute(include_str!("postgres/schema.sql"))
            .await
            .map_err(|cause| OperationError::database("create temporary DATACACHE", cause))?;
        Ok(Outcome::Changed(Self {
            lookup: lookup::Queries::prepare(db).await?,
            duplicate: prepare(db, DUPLICATE).await?,
            insert: prepare(db, INSERT).await?,
            refresh: prepare(db, REFRESH).await?,
            rank: prepare(db, RANK).await?,
            victims: prepare(db, VICTIMS).await?,
            delete: prepare(db, DELETE).await?,
        }))
    }
}

enum Store {
    Retained,
    Refused,
    Changed {
        used: Usage,
        dead_rows: usize,
        dead_bytes: usize,
    },
}

pub(super) struct Postgres {
    session: Session,
    queries: Queries,
    limits: CacheLimits,
    usage: Usage,
    anchor: Option<[u8; 64]>,
    churn_rows: usize,
    churn_bytes: usize,
}

impl Postgres {
    pub(super) async fn open(
        settings: &Settings,
        limits: CacheLimits,
        stop: impl Future<Output = ()>,
    ) -> Result<Option<Self>, OperationError> {
        let _ = bound(limits.records)?;
        let _ = bound(limits.reply_bytes)?;
        let _ = bound(limits.approximate_keys)?;
        let mut stop = pin!(stop);
        let Some(mut session) = Session::connect_cancellable(settings, stop.as_mut()).await? else {
            return Ok(None);
        };
        let queries = tokio::select! {
            biased;
            () = stop.as_mut() => None,
            result = session.write(Queries::initialize) => Some(result),
        };
        let queries = match queries {
            Some(Ok(queries)) => queries,
            Some(Err(error)) => return Err(session.close_after_failure(error).await),
            None => return session.close_after_cancellation().await.map(|()| None),
        };
        Ok(Some(Self {
            session,
            queries,
            limits,
            usage: Usage::default(),
            anchor: None,
            churn_rows: 0,
            churn_bytes: 0,
        }))
    }

    pub(super) async fn close(self) -> Result<(), OperationError> {
        self.session.close().await
    }

    pub(super) async fn close_after_cancellation(self) -> Result<(), OperationError> {
        self.session.close_after_cancellation().await
    }

    pub(super) async fn close_after_failure(self, error: OperationError) -> OperationError {
        self.session.close_after_failure(error).await
    }

    /// Returns false for an invalid-time or over-quota offer. Neither a
    /// rejected offer nor an uncertain transaction changes host counters.
    pub(super) async fn store(
        &mut self,
        row: &CacheRow<impl AsRef<[u8]>>,
        now: u64,
        identity: [u8; 32],
    ) -> Result<bool, OperationError> {
        let limits = self.limits;
        let payload = row.payload.as_ref();
        let charge = Usage::default()
            .charge(payload.len(), row.put_path.len())
            .map_err(usage_error)?;
        if row.expiration < now
            || !limits.valid_lengths(payload.len(), row.put_path.len())
            || !charge.fits(limits)
        {
            return Ok(false);
        }
        let anchor = peer_key(&identity);
        self.set_anchor(anchor).await?;
        let queries = &self.queries;
        let before = self.usage;
        let result = self
            .session
            .write(async |db| {
                let duplicate = db
                    .query_opt(
                        &queries.duplicate,
                        &[
                            &&row.key[..],
                            &row.kind.cast_signed(),
                            &&row.hash[..],
                            &payload,
                        ],
                    )
                    .await
                    .map_err(|cause| {
                        OperationError::database("check DATACACHE duplicate", cause)
                    })?;
                let existing = duplicate.as_ref().map(Existing::decode).transpose()?;
                if existing
                    .as_ref()
                    .is_some_and(|old| old.expiry >= row.expiration)
                {
                    return Ok(Outcome::Unchanged(Store::Retained));
                }

                let proximity = proximity(&anchor, &row.key);
                let adjusted = if let Some(old) = &existing {
                    before
                        .release(payload.len(), old.path)
                        .map_err(inconsistent_usage)?
                } else {
                    before
                };
                let mut used = adjusted
                    .charge(payload.len(), row.put_path.len())
                    .map_err(usage_error)?;
                if !used.fits(limits)
                    && !evict(
                        db,
                        queries,
                        &mut used,
                        limits,
                        existing.as_ref().map(|old| old.id),
                        Rank {
                            now: encode_u64(now),
                            expiry: encode_u64(row.expiration),
                            proximity,
                        },
                    )
                    .await?
                {
                    return Ok(Outcome::Unchanged(Store::Refused));
                }
                let dead_rows =
                    adjusted.records + 1 - used.records + usize::from(existing.is_some());
                let dead_bytes = (adjusted.payload + charge.payload - used.payload)
                    .saturating_add(adjusted.path + charge.path - used.path)
                    .saturating_add(existing.as_ref().map_or(0, |old| old.path));
                write_row(db, queries, row, existing, proximity).await?;
                Ok(Outcome::Changed(Store::Changed {
                    used,
                    dead_rows,
                    dead_bytes,
                }))
            })
            .await?;
        let stored = match result {
            Store::Retained => true,
            Store::Refused => false,
            Store::Changed {
                used,
                dead_rows,
                dead_bytes,
            } => {
                self.usage = used;
                self.churn_rows = self.churn_rows.saturating_add(dead_rows);
                self.churn_bytes = self.churn_bytes.saturating_add(dead_bytes);
                true
            }
        };
        self.reclaim().await?;
        Ok(stored)
    }

    async fn set_anchor(&mut self, anchor: [u8; 64]) -> Result<(), OperationError> {
        if self.anchor == Some(anchor) {
            return Ok(());
        }
        if self.usage.records != 0 {
            // Re-rank once per identity. Rolling this back with each refused
            // store would still generate dead tuple versions.
            let statement = &self.queries.rank;
            let changed = self
                .session
                .write(async |db| {
                    let rows = db
                        .execute(statement, &[&&anchor[..], &PROXIMITY_CAP])
                        .await
                        .map_err(|cause| OperationError::database("rank DATACACHE", cause))?;
                    let rows = usize::try_from(rows)
                        .map_err(|_| failure("rank DATACACHE count", Error::Capacity).retire())?;
                    Ok(Outcome::Changed(rows))
                })
                .await?;
            self.churn_rows = self.churn_rows.saturating_add(changed);
        }
        self.anchor = Some(anchor);
        Ok(())
    }

    async fn reclaim(&mut self) -> Result<(), OperationError> {
        if self.churn_rows >= VACUUM_ROWS || self.churn_bytes >= VACUUM_BYTES {
            // VACUUM changes physical storage only and must run outside a transaction.
            self.session
                .read(async |db| {
                    db.batch_execute("VACUUM pg_temp.gnunet_dht_cache")
                        .await
                        .map_err(|cause| {
                            OperationError::database("reclaim temporary DATACACHE", cause)
                        })
                })
                .await?;
            self.churn_rows = 0;
            self.churn_bytes = 0;
        }
        Ok(())
    }
}

fn failure(stage: &'static str, source: Error) -> OperationError {
    OperationError::new(stage, source)
}

fn usage_error(source: Error) -> OperationError {
    failure("cache-usage", source)
}

fn inconsistent_usage(source: Error) -> OperationError {
    usage_error(source).retire()
}

fn bound(value: usize) -> Result<i64, OperationError> {
    i64::try_from(value).map_err(|_| failure("DATACACHE limits", Error::Capacity))
}

async fn prepare(db: &Transaction<'_>, sql: &str) -> Result<Statement, OperationError> {
    db.prepare(sql)
        .await
        .map_err(|cause| OperationError::database("prepare DATACACHE", cause))
}

fn column<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a Row,
    index: usize,
) -> Result<T, OperationError> {
    row.try_get(index)
        .map_err(|cause| OperationError::database("decode DATACACHE", cause))
}

fn length(row: &Row, index: usize) -> Result<usize, OperationError> {
    usize::try_from(column::<i32>(row, index)?)
        .map_err(|_| failure("decode DATACACHE length", Error::InvalidInput).retire())
}

struct Existing {
    id: i64,
    expiry: u64,
    path: usize,
}

impl Existing {
    fn decode(row: &Row) -> Result<Self, OperationError> {
        Ok(Self {
            id: column(row, 0)?,
            expiry: decode_u64(column(row, 1)?),
            path: length(row, 2)?,
        })
    }
}

struct Rank {
    now: i64,
    expiry: i64,
    proximity: i16,
}

async fn evict(
    db: &Transaction<'_>,
    queries: &Queries,
    used: &mut Usage,
    limits: CacheLimits,
    protected: Option<i64>,
    rank: Rank,
) -> Result<bool, OperationError> {
    let mut victims = Vec::<i64>::new();
    while !used.fits(limits) {
        let rows = db
            .query(
                &queries.victims,
                &[
                    &protected,
                    &rank.now,
                    &rank.proximity,
                    &rank.expiry,
                    &(used.records > limits.records),
                    &(used.payload > limits.payload_bytes),
                    &(used.path > limits.path_bytes),
                    &EVICTION_PAGE,
                ],
            )
            .await
            .map_err(|cause| OperationError::database("select DATACACHE victims", cause))?;
        if rows.is_empty() {
            return Ok(false);
        }
        victims.clear();
        for row in &rows {
            let payload = length(row, 1)?;
            let path = length(row, 2)?;
            if used.records > limits.records
                || (payload != 0 && used.payload > limits.payload_bytes)
                || (path != 0 && used.path > limits.path_bytes)
            {
                *used = used.release(payload, path).map_err(inconsistent_usage)?;
                victims.push(column(row, 0)?);
            }
            if used.fits(limits) {
                break;
            }
        }
        let count = db
            .execute(&queries.delete, &[&victims])
            .await
            .map_err(|cause| OperationError::database("evict DATACACHE", cause))?;
        if count != victims.len() as u64 || count == 0 {
            return Err(failure("evict DATACACHE", Error::InvalidInput).retire());
        }
    }
    Ok(true)
}

async fn write_row(
    db: &Transaction<'_>,
    queries: &Queries,
    row: &CacheRow<impl AsRef<[u8]>>,
    existing: Option<Existing>,
    proximity: i16,
) -> Result<(), OperationError> {
    let key: &[u8] = &row.key;
    let kind = row.kind.cast_signed();
    let hash: &[u8] = &row.hash;
    let payload = row.payload.as_ref();
    let expiration = encode_u64(row.expiration);
    let options = row.options.cast_signed();
    let path = &row.put_path[..];
    let truncated = row.truncated_peer.as_ref().map(|bytes| &bytes[..]);
    let identity = row.routing_identity.as_ref().map(|bytes| &bytes[..]);
    let count = if let Some(old) = existing {
        db.execute(
            &queries.refresh,
            &[&old.id, &expiration, &options, &path, &truncated, &identity],
        )
        .await
    } else {
        db.execute(
            &queries.insert,
            &[
                &key,
                &kind,
                &hash,
                &payload,
                &expiration,
                &options,
                &path,
                &truncated,
                &identity,
                &proximity,
            ],
        )
        .await
    }
    .map_err(|cause| OperationError::database("write DATACACHE", cause))?;
    if count != 1 {
        return Err(failure("write DATACACHE", Error::InvalidInput).retire());
    }
    Ok(())
}
