//! SQLite transactions for the canonical bounded NAMECACHE view.

use super::transaction::{CompletedWork, EXPIRY_BATCH, Work};
use gnunet_namecache::{BorrowedBlock, Cache, Change, InsertOutcome, Limits};
use gnunet_sqlite_host::{Error, Exclusive, OpenMode, Schema, SchemaPolicy, limit_pages};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{AbsoluteTime, namecache::QUERY_LEN};
use rusqlite::{Transaction, params, types::ValueRef};
use std::{io, path::Path};

const BLOCKS: &str = "CREATE TABLE blocks (
    query BLOB PRIMARY KEY CHECK (length(query) = 64),
    expiration BLOB NOT NULL CHECK (length(expiration) = 8),
    block BLOB NOT NULL
) STRICT, WITHOUT ROWID";
const BY_EXPIRATION: &str = "CREATE INDEX by_expiration ON blocks (expiration)";
const SCHEMA: Schema = Schema::new(*b"GNCR", 1, &[BLOCKS, BY_EXPIRATION]);
const PUT: &str = "INSERT INTO blocks (query, expiration, block) VALUES (?1, ?2, ?3)
    ON CONFLICT (query) DO UPDATE SET expiration = excluded.expiration, block = excluded.block
    WHERE blocks.expiration <= excluded.expiration";
const DELETE: &str = "DELETE FROM blocks WHERE query = ?1";
const ROW_OVERHEAD: usize = 512;

pub(super) struct Sqlite(Exclusive);

impl Sqlite {
    pub(super) fn open(
        path: &Path,
        limits: Limits,
        now: AbsoluteTime,
    ) -> io::Result<(Self, Cache)> {
        let cache = Cache::new(limits).map_err(io::Error::other)?;
        let mut db = Exclusive::open(path, OpenMode::Create, limits.block_bytes + ROW_OVERHEAD)
            .map_err(io::Error::other)?;
        let cache = db
            .write(|tx| {
                SCHEMA.ensure(tx, SchemaPolicy::Initialize)?;
                // Reserve room for page splits, overflow fragments, and the expiration index.
                limit_pages(
                    tx,
                    limits.bytes.saturating_mul(3),
                    limits.entries.saturating_mul(2).saturating_add(16),
                )?;
                let (cache, expired) = recover(tx, cache, limits, now)?;
                if expired != 0 {
                    let cutoff = now.as_micros().to_be_bytes();
                    let retired = tx
                        .execute(
                            "DELETE FROM blocks WHERE expiration < ?1",
                            [cutoff.as_slice()],
                        )
                        .map_err(|cause| Error::sqlite("expire-on-recovery", cause))?;
                    check_count(retired, expired)?;
                }
                Ok(cache)
            })
            .map_err(io::Error::other)?;
        Ok((Self(db), cache))
    }

    pub(super) fn close(self) -> io::Result<()> {
        self.0.close().map_err(io::Error::other)
    }

    pub(super) fn run(&mut self, cache: &mut Cache, work: Work) -> io::Result<CompletedWork> {
        match work {
            Work::Request { change, pending } => {
                self.commit(cache, change)?;
                Ok(CompletedWork::Request(pending))
            }
            Work::Expiry { cutoff } => {
                let mut queries = [[0; QUERY_LEN]; EXPIRY_BATCH];
                // No subscriber can see this cache until publication succeeds.
                let removed =
                    cache.expire_batch(cutoff, &mut queries, |_| Ok::<(), io::Error>(()))?;
                if removed != 0 {
                    self.remove(&queries[..removed])?;
                }
                Ok(CompletedWork::Expiry { cutoff, removed })
            }
        }
    }

    pub(super) fn commit(&mut self, cache: &Cache, change: Change) -> io::Result<()> {
        match change {
            Change::Upsert(query) => {
                let block = cache
                    .retained_block(&query)
                    .ok_or_else(|| io::Error::other(Fault::Stale))?;
                let expiry = block.expiration().to_be_bytes();
                self.0
                    .write(|tx| {
                        let count = tx
                            .prepare_cached(PUT)
                            .and_then(|mut put| {
                                put.execute(params![
                                    query.as_slice(),
                                    expiry.as_slice(),
                                    block.as_bytes()
                                ])
                            })
                            .map_err(|cause| Error::sqlite("put", cause))?;
                        check_count(count, 1)
                    })
                    .map_err(io::Error::other)
            }
            Change::Delete(query) => self.remove(std::slice::from_ref(&query)),
        }
    }

    fn remove(&mut self, queries: &[[u8; QUERY_LEN]]) -> io::Result<()> {
        self.0
            .write(|tx| {
                let error = |cause| Error::sqlite("delete", cause);
                let mut delete = tx.prepare_cached(DELETE).map_err(error)?;
                for query in queries {
                    check_count(delete.execute([query.as_slice()]).map_err(error)?, 1)?;
                }
                Ok(())
            })
            .map_err(io::Error::other)
    }
}

fn recover(
    tx: &Transaction<'_>,
    mut cache: Cache,
    limits: Limits,
    now: AbsoluteTime,
) -> Result<(Cache, usize), Error> {
    let error = |cause| Error::sqlite("recover", cause);
    let mut load = tx
        .prepare("SELECT query, expiration, block FROM blocks ORDER BY query")
        .map_err(error)?;
    let mut rows = load.query([]).map_err(error)?;
    let mut count = 0;
    let mut expired = 0;
    let mut block_bytes = 0_usize;
    while let Some(row) = rows.next().map_err(error)? {
        if count == limits.entries {
            return Err(Error::fault("recovery-entry-capacity", Fault::Capacity));
        }
        count += 1;
        let query: [u8; QUERY_LEN] = row.get(0).map_err(error)?;
        let expiry = u64::from_be_bytes(row.get(1).map_err(error)?);
        let ValueRef::Blob(body) = row.get_ref(2).map_err(error)? else {
            return Err(Error::fault("block-type", Fault::Malformed));
        };
        if body.len() > limits.block_bytes {
            return Err(Error::fault("recovery-block-capacity", Fault::TooLarge));
        }
        block_bytes = block_bytes
            .checked_add(body.len())
            .filter(|&bytes| bytes <= limits.bytes)
            .ok_or_else(|| Error::fault("recovery-byte-capacity", Fault::Capacity))?;
        let block = BorrowedBlock::decode(body).map_err(|e| Error::fault("recovery-block", e))?;
        if block.query() != &query || block.expiration().as_micros() != expiry {
            return Err(Error::fault("recovery-metadata", Fault::Malformed));
        }
        if block.expiration() < now {
            expired += 1;
        } else if cache
            .insert_borrowed(block)
            .map_err(|e| Error::fault("recovery-cache", e))?
            != InsertOutcome::Inserted
        {
            return Err(Error::fault("recovery-duplicate-query", Fault::Conflict));
        }
    }
    Ok((cache, expired))
}

fn check_count(actual: usize, expected: usize) -> Result<(), Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(Error::fault("storage-row-count", Fault::Conflict))
    }
}
