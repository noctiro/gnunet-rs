//! Stream cache hits. When the total cache can exceed the reply budget, read
//! sizes first and request bodies only for admitted hits.

use super::{Postgres, bound, column, failure, length, prepare};
use crate::cache::replies::{Replies, ReplyBudget};
use futures_core::Stream;
use gnunet_dht::service::{CacheLookup, CacheRow};
use gnunet_postgres_host::{
    OperationError,
    bigint::{decode_u64, encode_u64},
};
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;
use std::{future::poll_fn, pin::pin};
use tokio_postgres::{Client, Row, Statement, Transaction, types::ToSql};

const ROW: &str = "c.key, c.kind, c.opts, c.expires, c.hash, c.payload, c.path,
    c.truncated, c.routing_identity";
const SIZE: &str = "c.id, octet_length(c.payload), octet_length(c.path), c.truncated IS NOT NULL";
const SELECTED: &str = "FROM unnest($1::BIGINT[]) WITH ORDINALITY AS wanted(id, sort_index)
    JOIN pg_temp.gnunet_dht_cache c USING (id)
    ORDER BY wanted.sort_index";

pub(super) struct Queries {
    exact: Selection,
    approximate: Selection,
    selected: Statement,
}

struct Selection {
    rows: Statement,
    sizes: Statement,
}

impl Queries {
    pub(super) async fn prepare(db: &Transaction<'_>) -> Result<Self, OperationError> {
        Ok(Self {
            exact: Selection::prepare(db, include_str!("exact.sql")).await?,
            approximate: Selection::prepare(db, include_str!("approximate.sql")).await?,
            selected: project(db, ROW, SELECTED).await?,
        })
    }
}

impl Selection {
    async fn prepare(db: &Transaction<'_>, from: &str) -> Result<Self, OperationError> {
        Ok(Self {
            rows: project(db, ROW, from).await?,
            sizes: project(db, SIZE, from).await?,
        })
    }
}

async fn project(
    db: &Transaction<'_>,
    columns: &str,
    from: &str,
) -> Result<Statement, OperationError> {
    prepare(db, &format!("SELECT {columns}\n{from}")).await
}

impl Postgres {
    pub(in crate::cache) async fn lookup(
        &mut self,
        query: CacheLookup,
    ) -> Result<Vec<CacheRow>, OperationError> {
        let limits = self.limits;
        let budget = ReplyBudget::new(limits);
        let Some(data_limit) = budget.data_limit().filter(|_| self.usage.records != 0) else {
            return Ok(Vec::new());
        };
        let all_fit = budget.fits_all(self.usage);
        let cache_records = self.usage.records;
        let records = bound(cache_records)?;
        let keys = bound(limits.approximate_keys.min(cache_records))?;
        let data_limit = (!all_fit).then(|| bound(data_limit)).transpose()?;
        let kind = query.kind.cast_signed();
        let expires = encode_u64(query.now);
        let key: &[u8] = &query.key;
        let queries = &self.queries.lookup;
        self.session
            .read(async |db| {
                let args: [&(dyn ToSql + Sync); 6] =
                    [&key, &kind, &expires, &records, &data_limit, &keys];
                let (selection, args) = if query.approximate {
                    (&queries.approximate, &args[..])
                } else {
                    (&queries.exact, &args[..4])
                };
                let mut replies = Replies::new(limits);
                let (rows, expected) = if all_fit {
                    (
                        db.query_raw(&selection.rows, args.iter().copied()).await,
                        None,
                    )
                } else {
                    let selected =
                        select(db, &selection.sizes, args, budget, cache_records).await?;
                    if selected.is_empty() {
                        return Ok(Vec::new());
                    }
                    // The connection owns this private table and has no pending writer.
                    (
                        db.query_raw(&queries.selected, [&selected]).await,
                        Some(selected.len()),
                    )
                };
                let mut rows = pin!(rows.map_err(lookup_failure)?);
                let mut count = 0;
                while let Some(row) = poll_fn(|cx| rows.as_mut().poll_next(cx)).await {
                    decode(&row.map_err(lookup_failure)?, &mut replies)?;
                    count += 1;
                }
                if expected.is_some_and(|expected| count != expected) {
                    return Err(failure("fetch DATACACHE results", Error::InvalidInput).retire());
                }
                Ok(replies.into_rows())
            })
            .await
    }
}

async fn select(
    db: &Client,
    statement: &Statement,
    args: &[&(dyn ToSql + Sync)],
    mut budget: ReplyBudget,
    records: usize,
) -> Result<Vec<i64>, OperationError> {
    let mut rows = pin!(
        db.query_raw(statement, args.iter().copied())
            .await
            .map_err(lookup_failure)?
    );
    let mut selected = Vec::new();
    while let Some(row) = poll_fn(|cx| rows.as_mut().poll_next(cx)).await {
        let row = row.map_err(lookup_failure)?;
        // Observe statement completion, even when no more rows can fit.
        if budget.data_limit().is_some()
            && budget
                .admit(length(&row, 1)?, length(&row, 2)?, column(&row, 3)?)
                .map_err(admit_failure)?
        {
            try_reserve_bounded(&mut selected, records, 1).map_err(admit_failure)?;
            selected.push(column(&row, 0)?);
        }
    }
    Ok(selected)
}

fn lookup_failure(cause: tokio_postgres::Error) -> OperationError {
    OperationError::database("select DATACACHE", cause)
}

fn admit_failure(cause: Error) -> OperationError {
    failure("admit DATACACHE row", cause).retire()
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], OperationError> {
    bytes
        .try_into()
        .map_err(|_| failure("decode DATACACHE", Error::InvalidInput).retire())
}

fn decode(row: &Row, replies: &mut Replies) -> Result<(), OperationError> {
    let accepted = replies.try_push(
        column(row, 5)?,
        column(row, 6)?,
        column::<Option<&[u8]>>(row, 7)?.map(array).transpose()?,
        admit_failure,
        |body| {
            Ok(CacheRow {
                key: array(column(row, 0)?)?,
                kind: column::<i32>(row, 1)?.cast_unsigned(),
                options: column::<i32>(row, 2)?.cast_unsigned(),
                expiration: decode_u64(column(row, 3)?),
                hash: array(column(row, 4)?)?,
                payload: body.payload,
                put_path: body.put_path,
                truncated_peer: body.truncated_peer,
                routing_identity: column::<Option<&[u8]>>(row, 8)?.map(array).transpose()?,
            })
        },
    )?;
    if !accepted {
        return Err(admit_failure(Error::Capacity));
    }
    Ok(())
}
