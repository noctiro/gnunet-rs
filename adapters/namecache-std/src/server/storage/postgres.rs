//! Bounded recovery and durable changes for the canonical NAMECACHE cache.

mod rows;

use super::transaction::{CompletedWork, EXPIRY_BATCH, Work};
use gnunet_namecache::{Cache, Change, Limits};
use gnunet_postgres_host::{OperationError, Outcome, Session, Settings, bigint::encode_u64};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{AbsoluteTime, namecache::QUERY_LEN};
use std::io;
use tokio_postgres::{Statement, Transaction};

const WRITER_LOCK: i64 = i64::from_be_bytes(*b"GNUNETNC");

pub(super) struct Postgres {
    session: Session,
    put: Statement,
    remove: Statement,
}

impl Postgres {
    pub(super) async fn close(self) -> io::Result<()> {
        self.session.close().await.map_err(io::Error::other)
    }

    pub(super) async fn open(
        settings: &Settings,
        limits: Limits,
        now: AbsoluteTime,
    ) -> io::Result<(Self, Cache)> {
        let (session, (cache, put, remove)) = Session::open(settings, WRITER_LOCK, async |db| {
            rows::initialize(db, limits, now).await
        })
        .await
        .map_err(io::Error::other)?;
        Ok((
            Self {
                session,
                put,
                remove,
            },
            cache,
        ))
    }

    pub(super) async fn run(&mut self, cache: &mut Cache, work: Work) -> io::Result<CompletedWork> {
        match work {
            Work::Request { change, pending } => {
                self.commit(cache, change).await?;
                Ok(CompletedWork::Request(pending))
            }
            Work::Expiry { cutoff } => {
                let mut queries = [[0; QUERY_LEN]; EXPIRY_BATCH];
                // The reactor cannot serve this cache until the task returns.
                // A failing SQL commit retires the owned cache with the session.
                let removed =
                    cache.expire_batch(cutoff, &mut queries, |_| Ok::<(), io::Error>(()))?;
                self.remove_queries(&queries[..removed]).await?;
                Ok(CompletedWork::Expiry { cutoff, removed })
            }
        }
    }

    async fn commit(&mut self, cache: &Cache, change: Change) -> io::Result<()> {
        match change {
            Change::Upsert(query) => {
                let block = cache
                    .retained_block(&query)
                    .ok_or(Fault::Stale)
                    .map_err(io::Error::other)?;
                let expiration = sql_time(block.expiration());
                let put = &self.put;
                self.session
                    .write(async |db| {
                        let count = db
                            .execute(put, &[&&query[..], &expiration, &block.as_bytes()])
                            .await
                            .map_err(|source| database("put", source))?;
                        check_count(count, 1)?;
                        Ok(Outcome::Changed(()))
                    })
                    .await
                    .map_err(io::Error::other)
            }
            Change::Delete(query) => self.remove_queries(std::slice::from_ref(&query)).await,
        }
    }

    async fn remove_queries(&mut self, queries: &[[u8; QUERY_LEN]]) -> io::Result<()> {
        if queries.is_empty() {
            return Ok(());
        }
        let remove = &self.remove;
        self.session
            .write(async |db| {
                remove_queries(db, remove, queries).await?;
                Ok(Outcome::Changed(()))
            })
            .await
            .map_err(io::Error::other)
    }
}

async fn remove_queries(
    db: &Transaction<'_>,
    remove: &Statement,
    queries: &[[u8; QUERY_LEN]],
) -> Result<(), OperationError> {
    let mut keys = [&[][..]; EXPIRY_BATCH];
    let keys = keys
        .get_mut(..queries.len())
        .ok_or_else(|| fault("delete-batch", Fault::Capacity))?;
    for (slot, query) in keys.iter_mut().zip(queries) {
        *slot = query;
    }
    let count = db
        .execute(remove, &[&&*keys])
        .await
        .map_err(|source| database("delete", source))?;
    check_count(count, queries.len())
}

fn sql_time(time: AbsoluteTime) -> i64 {
    encode_u64(time.as_micros())
}

fn check_count(actual: u64, expected: usize) -> Result<(), OperationError> {
    if usize::try_from(actual) == Ok(expected) {
        Ok(())
    } else {
        Err(fault("storage-row-count", Fault::Conflict))
    }
}

fn fault(stage: &'static str, source: Fault) -> OperationError {
    OperationError::new(stage, source)
}

fn database(stage: &'static str, source: tokio_postgres::Error) -> OperationError {
    OperationError::database(stage, source)
}
