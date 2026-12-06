//! Actual bounded volatile storage for opaque official encrypted blocks.
use crate::{Block, BlockInfo, BorrowedBlock, InsertOutcome};
use alloc::vec::Vec;
use core::mem;
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{self as wire, QUERY_LEN, Request, Response},
};
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::{FrameInput, FrameStorage, FrameView, OwnedFrame};

/// Explicit finite allocation policy. Limits are internal resource bounds,
/// not a different block encoding or a private NAMECACHE protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum distinct query keys retained at once, subject to the byte budget.
    pub entries: usize,
    /// Maximum accounted metadata capacity plus ciphertext-buffer capacities.
    pub bytes: usize,
    /// Maximum whole encrypted block bytes, at most MAX_WIRE_BLOCK_BYTES.
    pub block_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 1024,
            bytes: 8 * 1024 * 1024,
            block_bytes: wire::MAX_VALUE_SIZE,
        }
    }
}
/// Current resource use, including reserved row metadata and buffer capacity.
/// Allocator and optional per-block reference count overhead are excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stats {
    /// Stored distinct queries.
    pub entries: usize,
    /// Retained ciphertext allocation capacities.
    pub block_bytes: usize,
    /// Metadata vector allocation capacity in bytes.
    pub metadata_bytes: usize,
}
impl Stats {
    /// Total accounted cache allocations, excluding the Cache value itself.
    pub fn accounted_bytes(self) -> usize {
        self.metadata_bytes.saturating_add(self.block_bytes)
    }
}

/// An actual memory change, identified by its enclosed block's query key.
/// A host may use it to publish the matching change to its own backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    /// A new or replacement block is now retained for this query.
    Upsert([u8; QUERY_LEN]),
    /// The original block for this query was removed.
    Delete([u8; QUERY_LEN]),
}

/// Which version of a query a cache retains after a successful insertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retention {
    /// Preserve the block with the greatest expiration, as in the SQL backends.
    LatestExpiration,
    /// Preserve the last block stored for the query, as in the flat-file backend.
    LatestWrite,
}

/// Structurally decoded opaque ciphertext with its original allocation.
pub struct OwnedBlock {
    info: BlockInfo,
    body: BlockStorage,
}

const ROW_BYTES: usize = mem::size_of::<OwnedBlock>();

impl OwnedBlock {
    /// Decode the query and expiration without copying the supplied buffer.
    pub fn decode(bytes: Vec<u8>) -> Result<Self, Error> {
        Ok(Self {
            info: BlockInfo::decode(&bytes)?,
            body: block_storage(bytes),
        })
    }

    /// The query derived from the carried block key.
    pub const fn query(&self) -> &[u8; QUERY_LEN] {
        &self.info.query
    }

    /// The original block expiration.
    pub const fn expiration(&self) -> AbsoluteTime {
        self.info.expiration
    }

    /// Borrow the exact encoded ciphertext, including its original metadata.
    pub fn as_bytes(&self) -> &[u8] {
        self.body.bytes()
    }
}

#[cfg(feature = "shared-frame")]
type BlockStorage = FrameStorage;

#[cfg(not(feature = "shared-frame"))]
struct BlockStorage(Vec<u8>);

fn block_storage(bytes: Vec<u8>) -> BlockStorage {
    #[cfg(feature = "shared-frame")]
    {
        OwnedFrame::new(bytes).into()
    }
    #[cfg(not(feature = "shared-frame"))]
    {
        BlockStorage(bytes)
    }
}

#[cfg(not(feature = "shared-frame"))]
impl BlockStorage {
    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn retained_bytes(&self) -> usize {
        self.0.capacity()
    }

    fn try_overwrite(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.0.capacity() {
            return false;
        }
        self.0.clear();
        self.0.extend_from_slice(bytes);
        true
    }
}

enum BlockInput<'a> {
    Borrowed(&'a [u8]),
    Owned(BlockStorage),
    #[cfg(feature = "shared-frame")]
    Frame(FrameInput<'a>),
}

impl BlockInput<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(body) => body.bytes(),
            #[cfg(feature = "shared-frame")]
            Self::Frame(frame) => frame.bytes(),
        }
    }

    fn required_capacity(&self) -> usize {
        match self {
            Self::Borrowed(bytes) => bytes.len(),
            Self::Owned(body) => body.retained_bytes(),
            #[cfg(feature = "shared-frame")]
            Self::Frame(frame) => frame.bytes().len(),
        }
    }

    fn into_storage<T>(
        self,
        #[cfg(feature = "shared-frame")] transfer_limit: usize,
        admit: impl FnOnce(usize) -> Result<T, Error>,
    ) -> Result<(BlockStorage, T), Error> {
        match self {
            Self::Borrowed(bytes) => {
                let mut owned = Vec::new();
                owned
                    .try_reserve_exact(bytes.len())
                    .map_err(|_| Error::Capacity)?;
                owned.extend_from_slice(bytes);
                let admitted = admit(owned.capacity())?;
                Ok((block_storage(owned), admitted))
            }
            Self::Owned(body) => {
                let admitted = admit(body.retained_bytes())?;
                Ok((body, admitted))
            }
            #[cfg(feature = "shared-frame")]
            Self::Frame(mut frame) => {
                let limit = transfer_limit.min(frame.bytes().len() + wire::BLOCK_PREFIX);
                let (body, admitted) =
                    frame.try_retain_with(limit, |_, capacity| admit(capacity))?;
                Ok((body.into(), admitted))
            }
        }
    }
}

/// Sorted, bounded query map. Payloads are never moved/copied during metadata
/// insertion, and lookup needs no allocation. This is real in-memory storage,
/// not a promise that any filesystem backend committed or can recover it.
pub struct Cache {
    limits: Limits,
    retention: Retention,
    rows: Vec<OwnedBlock>,
    block_bytes: usize,
}
impl Cache {
    /// Create an empty cache without allocating. Index and ciphertext capacity
    /// count against the same byte budget as entries are admitted.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        Self::with_retention(limits, Retention::LatestExpiration)
    }

    /// Create an empty bounded cache using the selected replacement semantics.
    pub fn with_retention(limits: Limits, retention: Retention) -> Result<Self, Error> {
        if limits.block_bytes > wire::MAX_WIRE_BLOCK_BYTES {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            limits,
            retention,
            rows: Vec::new(),
            block_bytes: 0,
        })
    }
    /// Read current resource accounting without inspecting block contents.
    pub fn stats(&self) -> Stats {
        Stats {
            entries: self.rows.len(),
            block_bytes: self.block_bytes,
            metadata_bytes: self.rows.capacity() * ROW_BYTES,
        }
    }
    fn locate(&self, query: &[u8; QUERY_LEN]) -> Result<usize, usize> {
        self.rows.binary_search_by(|row| row.info.query.cmp(query))
    }
    /// Borrow the retained block and its decoded metadata without parsing again.
    pub fn retained_block(&self, query: &[u8; QUERY_LEN]) -> Option<&OwnedBlock> {
        self.locate(query).ok().map(|i| &self.rows[i])
    }
    /// Lookup the retained block, without signature checking or decryption.
    /// As in the reference SQL backend, expiration removal is an
    /// explicit maintenance operation; this raw lookup does not invent a miss
    /// from an unconsulted clock. Consumers still enforce their own expiry.
    pub fn lookup(&self, query: &[u8; QUERY_LEN]) -> Result<Option<Block<'_>>, Error> {
        self.retained_bytes(query).map(Block::decode).transpose()
    }
    /// Borrow the exact retained ciphertext without re-parsing the block.
    pub fn retained_bytes(&self, query: &[u8; QUERY_LEN]) -> Option<&[u8]> {
        self.retained_block(query).map(OwnedBlock::as_bytes)
    }
    /// Borrow retained ciphertexts in query order without copying their buffers.
    pub fn retained_blocks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.rows.iter().map(OwnedBlock::as_bytes)
    }
    /// Build a lookup response using the retained ciphertext and decoded expiration.
    pub fn lookup_reply(&self, rid: u32, query: &[u8; QUERY_LEN]) -> Response<'_> {
        let (expiration, block) = self
            .retained_block(query)
            .map_or((AbsoluteTime::UNIX_EPOCH, &[][..]), |entry| {
                (entry.expiration(), entry.as_bytes())
            });
        Response::Lookup {
            rid,
            expiration,
            block,
        }
    }

    /// Lend a retained lookup body, allowing the caller to share its backing
    /// allocation within its own capacity limit. A shared body survives any
    /// subsequent cache replacement, deletion or expiry.
    #[cfg(feature = "shared-frame")]
    pub fn lookup_frame(
        &mut self,
        query: &[u8; QUERY_LEN],
    ) -> Option<(AbsoluteTime, FrameView<'_>)> {
        let index = self.locate(query).ok()?;
        let row = &mut self.rows[index];
        Some((row.info.expiration, row.body.view()))
    }
    /// Structurally validate and actually cache a complete encrypted block.
    /// The official service/backend also treats the ciphertext as opaque and
    /// derives its query/expiration from the block, not the outer IPC field.
    /// The caller/client is responsible for public signature validation.
    /// Any allocation/size failure leaves the cache unchanged.
    pub fn insert(&mut self, bytes: &[u8]) -> Result<InsertOutcome, Error> {
        self.insert_keyed(BlockInput::Borrowed(bytes))
            .map(|(outcome, _)| outcome)
    }
    /// Admit a borrowed, decoded block without deriving its query again.
    ///
    /// # Errors
    /// A size or allocation refusal leaves the cache unchanged.
    pub fn insert_borrowed(&mut self, block: BorrowedBlock<'_>) -> Result<InsertOutcome, Error> {
        self.check_len(block.bytes.len())?;
        self.insert_decoded(block.info, BlockInput::Borrowed(block.bytes))
    }
    /// Admit a decoded block without copying its buffer. The entire supplied
    /// capacity counts against the cache budget.
    pub fn insert_owned(&mut self, block: OwnedBlock) -> Result<InsertOutcome, Error> {
        self.check_len(block.body.bytes().len())?;
        self.insert_decoded(block.info, BlockInput::Owned(block.body))
    }
    fn check_len(&self, len: usize) -> Result<(), Error> {
        if len > self.limits.block_bytes {
            return Err(Error::TooLarge);
        }
        Ok(())
    }
    fn insert_keyed(
        &mut self,
        input: BlockInput<'_>,
    ) -> Result<(InsertOutcome, [u8; QUERY_LEN]), Error> {
        self.check_len(input.bytes().len())?;
        let info = BlockInfo::decode(input.bytes())?;
        let outcome = self.insert_decoded(info, input)?;
        Ok((outcome, info.query))
    }
    fn insert_decoded(
        &mut self,
        info: BlockInfo,
        input: BlockInput<'_>,
    ) -> Result<InsertOutcome, Error> {
        let location = self.locate(&info.query);
        let (previous, needed) = match location {
            Ok(i) => {
                let old = &mut self.rows[i];
                let retained = match self.retention {
                    Retention::LatestExpiration => {
                        old.info.retained(old.body.bytes(), info, input.bytes())
                    }
                    Retention::LatestWrite if old.body.bytes() == input.bytes() => {
                        Some(InsertOutcome::AlreadyPresent)
                    }
                    Retention::LatestWrite => None,
                };
                if let Some(retained) = retained {
                    return Ok(retained);
                }
                if !matches!(&input, BlockInput::Owned(_)) && old.body.try_overwrite(input.bytes())
                {
                    // Reuse already charged capacity when no reply owns the old bytes.
                    old.info = info;
                    return Ok(InsertOutcome::Replaced);
                }
                (old.body.retained_bytes(), self.rows.len())
            }
            Err(_) => {
                if self.rows.len() == self.limits.entries {
                    return Err(Error::Capacity);
                }
                (0, self.rows.len() + 1)
            }
        };
        let retained = self.block_bytes.checked_sub(previous).ok_or(Error::Stale)?;
        let projected = retained
            .checked_add(input.required_capacity())
            .ok_or(Error::Overflow)?;
        let maximum = self.index_limit(projected, needed)?;
        #[cfg(feature = "shared-frame")]
        let transfer_limit = {
            // Optional IPC headroom must not force an otherwise unnecessary index rebuild.
            let index = self.rows.capacity().clamp(needed, maximum);
            self.limits.bytes - retained - index * ROW_BYTES
        };
        let (body, used) = input.into_storage(
            #[cfg(feature = "shared-frame")]
            transfer_limit,
            |capacity| {
                let used = retained.checked_add(capacity).ok_or(Error::Overflow)?;
                let maximum = if used == projected {
                    maximum
                } else {
                    self.index_limit(used, needed)?
                };
                self.fit_index(needed, maximum)?;
                Ok(used)
            },
        )?;
        let entry = OwnedBlock { info, body };
        let result = match location {
            Ok(i) => {
                self.rows[i] = entry;
                InsertOutcome::Replaced
            }
            Err(i) => {
                self.rows.insert(i, entry);
                InsertOutcome::Inserted
            }
        };
        self.block_bytes = used;
        Ok(result)
    }

    fn index_limit(&self, block_bytes: usize, needed: usize) -> Result<usize, Error> {
        let available = self
            .limits
            .bytes
            .checked_sub(block_bytes)
            .ok_or(Error::Capacity)?;
        let maximum = (available / ROW_BYTES).min(self.limits.entries);
        if maximum < needed {
            Err(Error::Capacity)
        } else {
            Ok(maximum)
        }
    }

    fn fit_index(&mut self, needed: usize, maximum: usize) -> Result<(), Error> {
        let current = self.rows.capacity();
        if current < needed {
            let target = current.saturating_mul(2).max(needed).min(maximum);
            self.rebuild_index(target, maximum)?;
        } else if current > maximum {
            self.rebuild_index(needed, maximum)?;
        }
        Ok(())
    }

    fn rebuild_index(&mut self, target: usize, maximum: usize) -> Result<(), Error> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(target)
            .map_err(|_| Error::Capacity)?;
        if rows.capacity() > maximum {
            return Err(Error::Capacity);
        }
        // Swap only after the replacement allocation has passed its budget.
        // Moving the rows leaves their ciphertext allocations in place.
        rows.append(&mut self.rows);
        self.rows = rows;
        Ok(())
    }

    fn compact_index(&mut self) {
        let live = self.rows.len();
        let capacity = self.rows.capacity();
        if live == 0 {
            self.rows = Vec::new();
        } else if live <= capacity / 4 {
            // Leave room for normal churn after a sustained drop in use.
            let _reclaimed = self.rebuild_index(live * 2, capacity / 2);
        }
    }

    /// Actually remove the query, returning false only when it was absent.
    /// Keeping only the greatest version makes this equivalent to deleting all
    /// SQL rows under that query; lower versions cannot become unexpired later.
    pub fn delete(&mut self, query: &[u8; QUERY_LEN]) -> bool {
        let Ok(i) = self.locate(query) else {
            return false;
        };
        let removed = self.rows.remove(i);
        self.block_bytes -= removed.body.retained_bytes();
        drop(removed);
        self.compact_index();
        true
    }
    /// Walk the query keys eligible for explicit expiry without changing them.
    pub fn expired_queries(&self, now: AbsoluteTime) -> impl Iterator<Item = &[u8; QUERY_LEN]> {
        self.rows
            .iter()
            .filter(move |row| row.info.expiration < now)
            .map(|row| &row.info.query)
    }
    /// Actually discard blocks strictly older than caller-supplied trusted UTC.
    /// Equality stays valid, matching the official SQL expiration predicate.
    /// The caller chooses scheduling (SQLite hourly, PostgreSQL on cache calls).
    pub fn expire_before(&mut self, now: AbsoluteTime) -> usize {
        self.remove_expired(now, usize::MAX)
    }

    /// Persist then remove at most one batch of expired queries, in key order.
    /// The scratch length limits the batch. Only blocks with expiration strictly
    /// before `now` are selected, and an empty batch does not call `persist`.
    ///
    /// # Errors
    ///
    /// Returns the persistence error without removing any cached blocks. The
    /// callback is responsible for handling any partial external changes.
    pub fn expire_batch<E>(
        &mut self,
        now: AbsoluteTime,
        scratch: &mut [[u8; QUERY_LEN]],
        persist: impl FnOnce(&[[u8; QUERY_LEN]]) -> Result<(), E>,
    ) -> Result<usize, E> {
        let mut count = 0;
        for (slot, query) in scratch.iter_mut().zip(self.expired_queries(now)) {
            *slot = *query;
            count += 1;
        }
        if count == 0 {
            return Ok(0);
        }
        persist(&scratch[..count])?;
        Ok(self.remove_expired(now, count))
    }

    fn remove_expired(&mut self, now: AbsoluteTime, limit: usize) -> usize {
        let mut removed = 0;
        let mut freed = 0;
        self.rows.retain(|row| {
            if removed < limit && row.info.expiration < now {
                removed += 1;
                freed += row.body.retained_bytes();
                false
            } else {
                true
            }
        });
        self.block_bytes -= freed;
        if removed != 0 {
            self.compact_index();
        }
        removed
    }
    /// Apply an official request to this actual memory backend. Only after
    /// insert/delete has completed is its result generated. There is no durable
    /// disk receipt, publication claim, synthetic cancel, or extra completion.
    /// A resource refusal is an actual SYSERR; malformed block input is an error
    /// for the native owner to reject/close, never a fabricated cache success.
    pub fn handle<'a>(&'a mut self, request: Request<'_>) -> Result<Response<'a>, Error> {
        self.apply(request).map(|(response, _)| response)
    }
    /// Apply an official request and describe any actual change to retained
    /// data. Duplicate or older stores and absent deletes have no change.
    /// The response and change report only in-memory results.
    pub fn apply<'a>(
        &'a mut self,
        request: Request<'_>,
    ) -> Result<(Response<'a>, Option<Change>), Error> {
        match request {
            Request::Lookup { rid, query } => Ok((self.lookup_reply(rid, query), None)),
            Request::Cache { rid, block, .. } => {
                Self::cache_result(rid, self.insert_keyed(BlockInput::Borrowed(block)))
            }
            Request::Delete { rid, query } => {
                let (result, change) = if self.delete(query) {
                    (wire::OK, Some(Change::Delete(*query)))
                } else {
                    (wire::NO, None)
                };
                Ok((Response::Delete { rid, result }, change))
            }
        }
    }

    /// Apply CACHE to the selected encrypted block, after the IPC prefix was decoded and skipped.
    /// The existing entry is reused when possible. Otherwise, a bounded original allocation is
    /// moved only after admission, or the ciphertext alone is copied to fit the cache budget.
    ///
    /// # Errors
    /// Invalid blocks fail without changing the cache. Resource refusal returns the official
    /// CACHE `SYSERR` and leaves the original input backing in place.
    #[cfg(feature = "shared-frame")]
    pub fn apply_cache_frame(
        &mut self,
        rid: u32,
        frame: FrameInput<'_>,
    ) -> Result<(Response<'static>, Option<Change>), Error> {
        Self::cache_result(rid, self.insert_keyed(BlockInput::Frame(frame)))
    }

    fn cache_result(
        rid: u32,
        inserted: Result<(InsertOutcome, [u8; QUERY_LEN]), Error>,
    ) -> Result<(Response<'static>, Option<Change>), Error> {
        let (result, change) = match inserted {
            Ok((InsertOutcome::Inserted | InsertOutcome::Replaced, query)) => {
                (wire::OK, Some(Change::Upsert(query)))
            }
            Ok((InsertOutcome::AlreadyPresent | InsertOutcome::RetainedNewer, _)) => {
                (wire::OK, None)
            }
            Err(Error::Capacity | Error::TooLarge) => (wire::SYSERR, None),
            Err(error) => return Err(error),
        };
        Ok((Response::Cache { rid, result }, change))
    }
}
