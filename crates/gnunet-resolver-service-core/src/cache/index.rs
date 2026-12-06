//! Dynamic buckets in recency order, each owning its records in source order.

mod names;

use super::{
    CacheRecord, MAX_CACHE, NameRef, PacketAdmission,
    table::{Id, Prefix, Slot, Table},
};
use crate::{
    pool::{BlobKey, BytePool},
    storage::BoundedStorage,
};
use core::num::NonZeroUsize;
use gnunet_types::Error;
use names::{Links, Names};

pub(super) type BucketId = Id<Bucket>;
type RowId = Id<Row>;

/// Opaque bucket metadata held in a caller-owned slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bucket {
    key: BlobKey,
    newer: Option<BucketId>,
    older: Option<BucketId>,
    records: RecordChain,
    name_links: Links,
}

/// Opaque record-chain metadata held in a caller-owned slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    record: CacheRecord,
    next: Option<RowId>,
}

/// Nonempty row chain whose minimum UTC expiration is kept with its head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecordChain {
    first: RowId,
    earliest_expiry: u64,
}

impl RecordChain {
    fn prepend(
        rows: &mut Table<'_, Row>,
        tail: Option<Self>,
        record: CacheRecord,
    ) -> Result<Self, Error> {
        Ok(Self {
            first: rows.insert(Row {
                record,
                next: tail.map(|chain| chain.first),
            })?,
            earliest_expiry: tail.map_or(record.expires, |chain| {
                chain.earliest_expiry.min(record.expires)
            }),
        })
    }
}

/// One caller-owned slot for a dynamic cache bucket.
pub type BucketSlot = Slot<Bucket>;
/// One caller-owned slot for a dynamic cache record.
pub type RecordSlot = Slot<Row>;

pub(super) struct Batch {
    key: BlobKey,
    bucket: Option<BucketId>,
}

pub(super) enum LookupProbe {
    Found(BucketId),
    Miss,
    ExpiryDue,
}

#[derive(Clone, Copy)]
pub(super) enum PacketTarget {
    Unchanged,
    Existing(BucketId),
    New(BlobKey),
}

#[derive(Clone, Copy)]
struct Victims {
    // The nonempty oldest prefix, visited in the original eviction order.
    last: BucketId,
    count: NonZeroUsize,
}

#[derive(Clone, Copy)]
pub(super) struct PacketPlan {
    pub(super) target: PacketTarget,
    victims: Option<Victims>,
}

impl PacketPlan {
    pub(super) fn needs_eviction(self) -> bool {
        self.victims.is_some()
    }

    pub(super) fn stop_before(self) -> Option<BucketId> {
        self.victims.map(|victims| victims.last)
    }
}

/// The unlinked victims are still carried by their original slots. A newly
/// inserted bucket reuses the last victim's slot, so that record chain is held
/// here until the byte pool can release its pins.
#[derive(Default)]
pub(super) struct RetiredBuckets {
    first: Option<BucketId>,
    remaining: usize,
    reused: Option<Bucket>,
}

/// Appended rows are readable for reply selection but remain unreachable from
/// the live bucket chain until publication.
pub(super) struct PacketIndex<'view, 'storage> {
    index: &'view mut Dynamic<'storage>,
    plan: PacketPlan,
    records: Option<RecordChain>,
    prefix: Option<Prefix<Row>>,
}

impl<'storage> PacketIndex<'_, 'storage> {
    pub(super) fn prepend(&mut self, record: CacheRecord) -> Result<(), Error> {
        self.records = Some(RecordChain::prepend(
            &mut self.index.rows,
            self.records,
            record,
        )?);
        Ok(())
    }

    pub(super) fn appended(&self) -> Records<'_, 'storage> {
        Records {
            rows: &self.index.rows,
            next: self.records.map(|chain| chain.first),
        }
    }

    pub(super) fn records(&self, bucket: BucketId) -> Result<Records<'_, 'storage>, Error> {
        if matches!(self.plan.target, PacketTarget::Existing(target) if target == bucket) {
            Ok(self.appended())
        } else {
            self.index.records(bucket)
        }
    }

    pub(super) fn probe(
        &self,
        pool: &BytePool<'_>,
        key: BlobKey,
        now: u64,
    ) -> Result<LookupProbe, Error> {
        self.index
            .probe_packet(pool, pool.get_key(key)?, now, self.plan)
    }

    pub(super) fn new_bucket(&self) -> bool {
        self.new_key().is_some()
    }

    pub(super) fn appended_chain_needs_expiry(&self, now: u64) -> bool {
        self.records
            .is_some_and(|chain| chain.earliest_expiry < now)
    }

    /// Copy the indexed rows including the prepared prefix. The same plan can
    /// then publish in scratch without reprojecting the input packet.
    pub(super) fn copy_into<'copy>(
        &self,
        dest: &'copy mut Dynamic<'storage>,
    ) -> Result<PacketIndex<'copy, 'storage>, Error> {
        dest.copy_from(self.index)?;
        Ok(PacketIndex {
            index: dest,
            plan: self.plan,
            records: self.records,
            prefix: None,
        })
    }

    pub(super) fn new_key(&self) -> Option<BlobKey> {
        match self.plan.target {
            PacketTarget::New(key) => Some(key),
            _ => None,
        }
    }

    pub(super) fn publish(
        &mut self,
        pool: &BytePool<'_>,
        promote: Option<BucketId>,
    ) -> Result<RetiredBuckets, Error> {
        let replacement = match self.plan.target {
            PacketTarget::Unchanged => None,
            PacketTarget::New(_) if promote.is_some() => return Err(Error::Malformed),
            _ => Some(self.records.ok_or(Error::Malformed)?),
        };
        if let Some(id) = promote {
            self.index.promote(id)?;
        }
        let retired = if let Some(victims) = self.plan.victims {
            self.index
                .detach_victims(pool, victims, self.new_key().is_some())?
        } else {
            RetiredBuckets::default()
        };
        if let Some(records) = replacement {
            match self.plan.target {
                PacketTarget::New(key) => {
                    self.index.create_bucket(pool, key, records)?;
                }
                PacketTarget::Existing(id) => {
                    // The plan excluded this bucket from retirement.
                    self.index.replace_records(pool, id, records)?;
                }
                PacketTarget::Unchanged => {}
            }
        }
        self.prefix = None;
        Ok(retired)
    }

    pub(super) fn reclaim(
        &mut self,
        pool: &mut BytePool<'_>,
        retired: RetiredBuckets,
    ) -> Result<(), Error> {
        let mut cursor = retired.first;
        for _ in 0..retired.remaining {
            let bucket = self.index.buckets.remove(cursor.ok_or(Error::Malformed)?)?;
            cursor = bucket.newer;
            self.index.release_bucket(pool, bucket)?;
        }
        if let Some(bucket) = retired.reused {
            self.index.release_bucket(pool, bucket)?;
        }
        Ok(())
    }
}

impl Drop for PacketIndex<'_, '_> {
    fn drop(&mut self) {
        if let Some(prefix) = self.prefix.take() {
            let first = self.records.map(|chain| chain.first);
            let result = self
                .index
                .rows
                .restore_prefix(prefix, first, |row| row.next);
            debug_assert!(
                result.is_ok(),
                "packet append must preserve the original row chain"
            );
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Dynamic<'a> {
    buckets: Table<'a, Bucket>,
    rows: Table<'a, Row>,
    names: Names,
    newest: Option<BucketId>,
    oldest: Option<BucketId>,
}

impl<'a> Dynamic<'a> {
    pub(super) fn new(
        buckets: BoundedStorage<'a, BucketSlot>,
        records: BoundedStorage<'a, RecordSlot>,
    ) -> Result<Self, Error> {
        Ok(Self {
            buckets: Table::new(buckets)?,
            rows: Table::new(records)?,
            names: Names::default(),
            newest: None,
            oldest: None,
        })
    }

    pub(super) fn same_geometry(&self, other: &Self) -> bool {
        self.buckets.capacity() == other.buckets.capacity()
            && self.rows.capacity() == other.rows.capacity()
    }

    pub(super) fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        self.buckets.copy_from(&other.buckets)?;
        self.rows.copy_from(&other.rows)?;
        self.names = other.names;
        self.newest = other.newest;
        self.oldest = other.oldest;
        Ok(())
    }

    pub(super) fn reset(&mut self) {
        self.buckets.reset();
        self.rows.reset();
        self.names = Names::default();
        self.newest = None;
        self.oldest = None;
    }

    pub(super) fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    pub(super) fn record_count(&self) -> usize {
        self.rows.len()
    }

    fn find(&self, pool: &BytePool<'_>, key: BlobKey) -> Result<Option<BucketId>, Error> {
        let name = pool.get_key(key)?;
        if let Some(id) = self.newest
            && pool
                .get_key(self.buckets.get(id)?.key)?
                .eq_ignore_ascii_case(name)
        {
            return Ok(Some(id));
        }
        self.names.find(&self.buckets, pool, name)
    }

    fn exact(&self, pool: &BytePool<'_>, name: &[u8]) -> Result<Option<BucketId>, Error> {
        if let Some(id) = self.newest
            && pool.get_key(self.buckets.get(id)?.key)? == name
        {
            return Ok(Some(id));
        }
        let candidate = self.names.find(&self.buckets, pool, name)?;
        self.exact_candidate(pool, name, candidate)
    }

    fn exact_candidate(
        &self,
        pool: &BytePool<'_>,
        name: &[u8],
        candidate: Option<BucketId>,
    ) -> Result<Option<BucketId>, Error> {
        if let Some(id) = candidate
            && pool.get_key(self.buckets.get(id)?.key)? == name
        {
            return Ok(Some(id));
        }
        Ok(None)
    }

    fn link_newest(&mut self, id: BucketId) -> Result<(), Error> {
        let bucket = self.buckets.get_mut(id)?;
        bucket.newer = None;
        bucket.older = self.newest;
        if let Some(prior) = self.newest {
            self.buckets.get_mut(prior)?.newer = Some(id);
        } else {
            self.oldest = Some(id);
        }
        self.newest = Some(id);
        Ok(())
    }

    fn create_bucket(
        &mut self,
        pool: &BytePool<'_>,
        key: BlobKey,
        records: RecordChain,
    ) -> Result<BucketId, Error> {
        if let Some(prior) = self.newest {
            self.buckets.get(prior)?;
        }
        let id = self.buckets.insert(Bucket {
            key,
            newer: None,
            older: None,
            records,
            name_links: Links::leaf(records.earliest_expiry),
        })?;
        self.names.insert(&mut self.buckets, pool, id)?;
        self.link_newest(id)?;
        Ok(id)
    }

    fn unlink(&mut self, bucket: Bucket) -> Result<(), Error> {
        if let Some(newer) = bucket.newer {
            self.buckets.get_mut(newer)?.older = bucket.older;
        } else {
            self.newest = bucket.older;
        }
        if let Some(older) = bucket.older {
            self.buckets.get_mut(older)?.newer = bucket.newer;
        } else {
            self.oldest = bucket.newer;
        }
        Ok(())
    }

    fn validate_promotion(&self, id: BucketId) -> Result<(), Error> {
        let bucket = self.buckets.get(id)?;
        for linked in [bucket.newer, bucket.older, self.newest]
            .into_iter()
            .flatten()
        {
            self.buckets.get(linked)?;
        }
        Ok(())
    }

    fn promote_validated(&mut self, id: BucketId) -> Result<(), Error> {
        if self.newest != Some(id) {
            let bucket = *self.buckets.get(id)?;
            self.unlink(bucket)?;
            self.link_newest(id)?;
        }
        Ok(())
    }

    pub(super) fn promote(&mut self, id: BucketId) -> Result<(), Error> {
        if self.newest != Some(id) {
            self.validate_promotion(id)?;
        }
        self.promote_validated(id)
    }

    pub(super) fn promote_lookup(
        &mut self,
        original: Option<BucketId>,
        search: Option<BucketId>,
    ) -> Result<(), Error> {
        let (Some(initial), Some(expanded)) = (original, search) else {
            return original.or(search).map_or(Ok(()), |id| self.promote(id));
        };
        self.validate_promotion(initial)?;
        self.validate_promotion(expanded)?;
        // A promotion retains all bucket slots. Any links changed by the
        // first promotion point only to IDs already checked above.
        self.promote_validated(initial)?;
        self.promote_validated(expanded)
    }

    fn detach(&mut self, pool: &BytePool<'_>, id: BucketId) -> Result<Bucket, Error> {
        self.names.remove(&mut self.buckets, pool, id)?;
        let bucket = self.buckets.remove(id)?;
        self.unlink(bucket)?;
        Ok(bucket)
    }

    fn remove(&mut self, pool: &mut BytePool<'_>, id: BucketId) -> Result<(), Error> {
        let bucket = self.detach(pool, id)?;
        self.release_bucket(pool, bucket)
    }

    fn release_bucket(&mut self, pool: &mut BytePool<'_>, bucket: Bucket) -> Result<(), Error> {
        pool.release_key(bucket.key)?;
        let mut cursor = Some(bucket.records.first);
        while let Some(id) = cursor {
            let row = self.rows.remove(id)?;
            cursor = row.next;
            row.record.release(pool)?;
        }
        Ok(())
    }

    pub(super) fn begin_batch(&mut self, pool: &mut BytePool<'_>) -> Result<(), Error> {
        while self.bucket_count() > MAX_CACHE {
            let oldest = self.oldest.ok_or(Error::Malformed)?;
            self.remove(pool, oldest)?;
        }
        Ok(())
    }

    pub(super) fn prepare_native(
        &mut self,
        pool: &mut BytePool<'_>,
        key: BlobKey,
        incoming: usize,
    ) -> Result<Batch, Error> {
        if incoming > self.rows.capacity() {
            return Err(Error::Capacity);
        }
        let current = self.find(pool, key)?;
        while self.rows.remaining() < incoming
            || (current.is_none() && self.buckets.remaining() == 0)
        {
            let oldest = self.oldest.ok_or(Error::Capacity)?;
            let victim = if Some(oldest) == current {
                self.buckets.get(oldest)?.newer.ok_or(Error::Capacity)?
            } else {
                oldest
            };
            self.remove(pool, victim)?;
        }
        self.rows.prepare(incoming)?;
        Ok(Batch {
            key,
            bucket: current,
        })
    }

    pub(super) fn batch(&self, pool: &BytePool<'_>, key: BlobKey) -> Result<Batch, Error> {
        Ok(Batch {
            key,
            bucket: self.find(pool, key)?,
        })
    }

    pub(super) fn plan_packet(
        &self,
        pool: &BytePool<'_>,
        key: BlobKey,
        count: usize,
        admission: PacketAdmission,
    ) -> Result<Option<PacketPlan>, Error> {
        if count == 0 {
            return Ok(Some(PacketPlan {
                target: PacketTarget::Unchanged,
                victims: None,
            }));
        }
        if self.rows.remaining() < count {
            return Ok(None);
        }
        let mut current = self.find(pool, key)?;
        let evictions = match admission {
            PacketAdmission::Stub => self.bucket_count().saturating_sub(MAX_CACHE),
            PacketAdmission::Native => {
                usize::from(current.is_none() && self.buckets.remaining() == 0)
            }
        };
        let victims = if let Some(count) = NonZeroUsize::new(evictions) {
            let mut id = self.oldest.ok_or(Error::Capacity)?;
            for _ in 1..count.get() {
                if current == Some(id) {
                    current = None;
                }
                id = self.buckets.get(id)?.newer.ok_or(Error::Malformed)?;
            }
            if current == Some(id) {
                current = None;
            }
            Some(Victims { last: id, count })
        } else {
            None
        };
        let target = if let Some(id) = current {
            PacketTarget::Existing(id)
        } else if self.buckets.remaining() != 0 || victims.is_some() {
            PacketTarget::New(key)
        } else {
            return Ok(None);
        };
        Ok(Some(PacketPlan { target, victims }))
    }

    pub(super) fn check_victims(&self, pool: &BytePool<'_>, plan: PacketPlan) -> Result<(), Error> {
        if let Some(victims) = plan.victims {
            let mut cursor = self.oldest;
            for _ in 0..victims.count.get() {
                let id = cursor.ok_or(Error::Malformed)?;
                let bucket = self.buckets.get(id)?;
                pool.get_key(bucket.key)?;
                for row in self.records(id)? {
                    for key in row?.keys() {
                        pool.get_key(key)?;
                    }
                }
                cursor = bucket.newer;
            }
        }
        Ok(())
    }

    fn detach_victims(
        &mut self,
        pool: &BytePool<'_>,
        victims: Victims,
        reuse: bool,
    ) -> Result<RetiredBuckets, Error> {
        let survivor = self.buckets.get(victims.last)?.newer;
        if let Some(survivor) = survivor {
            self.buckets.get(survivor)?;
        }
        let mut cursor = self.oldest;
        for _ in 0..victims.count.get() {
            let id = cursor.ok_or(Error::Malformed)?;
            cursor = self.buckets.get(id)?.newer;
            self.names.remove(&mut self.buckets, pool, id)?;
        }
        let retired = RetiredBuckets {
            first: self.oldest,
            remaining: victims.count.get() - usize::from(reuse),
            reused: if reuse {
                Some(self.buckets.remove(victims.last)?)
            } else {
                None
            },
        };
        if let Some(id) = survivor {
            self.buckets.get_mut(id)?.older = None;
        } else {
            self.newest = None;
        }
        self.oldest = survivor;
        Ok(retired)
    }

    pub(super) fn append_packet(
        &mut self,
        plan: PacketPlan,
        count: usize,
    ) -> Result<PacketIndex<'_, 'a>, Error> {
        self.rows.prepare(count)?;
        let records = match plan.target {
            PacketTarget::Unchanged => None,
            PacketTarget::Existing(id) => Some(self.buckets.get(id)?.records),
            PacketTarget::New(_) => {
                if plan.victims.is_none() {
                    self.buckets.prepare(1)?;
                }
                None
            }
        };
        let prefix = Some(self.rows.prefix());
        Ok(PacketIndex {
            index: self,
            plan,
            records,
            prefix,
        })
    }

    pub(super) fn prepend(
        &mut self,
        pool: &mut BytePool<'_>,
        batch: &mut Batch,
        record: CacheRecord,
    ) -> Result<(), Error> {
        if let Some(id) = batch.bucket {
            let old = self.buckets.get(id)?.records;
            let records = RecordChain::prepend(&mut self.rows, Some(old), record)?;
            self.replace_records(pool, id, records)?;
        } else {
            self.rows.prepare(1)?;
            self.buckets.prepare(1)?;
            pool.retain_key(batch.key)?;
            let records = RecordChain::prepend(&mut self.rows, None, record)?;
            batch.bucket = Some(self.create_bucket(pool, batch.key, records)?);
        }
        Ok(())
    }

    fn replace_records(
        &mut self,
        pool: &BytePool<'_>,
        id: BucketId,
        records: RecordChain,
    ) -> Result<(), Error> {
        self.names
            .replace_records(&mut self.buckets, pool, id, records)
    }

    fn expire(
        &mut self,
        pool: &mut BytePool<'_>,
        id: BucketId,
        first: RowId,
        now: u64,
    ) -> Result<bool, Error> {
        let mut first = Some(first);
        let mut previous = None;
        let mut cursor = first;
        let mut earliest_expiry = u64::MAX;
        while let Some(current) = cursor {
            let row = *self.rows.get(current)?;
            cursor = row.next;
            if row.record.expires < now {
                if let Some(previous) = previous {
                    self.rows.get_mut(previous)?.next = row.next;
                } else {
                    first = row.next;
                }
                self.rows.remove(current)?.record.release(pool)?;
            } else {
                previous = Some(current);
                earliest_expiry = earliest_expiry.min(row.record.expires);
            }
        }
        if let Some(first) = first {
            self.replace_records(
                pool,
                id,
                RecordChain {
                    first,
                    earliest_expiry,
                },
            )?;
            Ok(true)
        } else {
            pool.release_key(self.detach(pool, id)?.key)?;
            Ok(false)
        }
    }

    pub(super) fn probe(
        &self,
        pool: &BytePool<'_>,
        name: &[u8],
        now: u64,
    ) -> Result<LookupProbe, Error> {
        self.probe_match(self.exact(pool, name)?, now, None)
    }

    pub(super) fn probe_packet(
        &self,
        pool: &BytePool<'_>,
        name: &[u8],
        now: u64,
        plan: PacketPlan,
    ) -> Result<LookupProbe, Error> {
        let target = match plan.target {
            PacketTarget::Unchanged => self.exact(pool, name)?,
            PacketTarget::Existing(id) => self.exact_candidate(pool, name, Some(id))?,
            PacketTarget::New(_) => None,
        };
        self.probe_match(target, now, plan.stop_before())
    }

    fn probe_match(
        &self,
        target: Option<BucketId>,
        now: u64,
        stop: Option<BucketId>,
    ) -> Result<LookupProbe, Error> {
        if !self.names.expiry_due(&self.buckets, now)? {
            return Ok(target.map_or(LookupProbe::Miss, LookupProbe::Found));
        }
        let mut cursor = self.newest;
        while let Some(id) = cursor {
            if Some(id) == stop {
                break;
            }
            let bucket = self.buckets.get(id)?;
            if bucket.records.earliest_expiry < now {
                return Ok(LookupProbe::ExpiryDue);
            }
            if Some(id) == target {
                return Ok(LookupProbe::Found(id));
            }
            cursor = bucket.older;
        }
        Ok(LookupProbe::Miss)
    }

    pub(super) fn lookup(
        &mut self,
        pool: &mut BytePool<'_>,
        name: NameRef<'_>,
        now: u64,
    ) -> Result<Option<BucketId>, Error> {
        let target = self.exact(pool, name.bytes(pool)?)?;
        if !self.names.expiry_due(&self.buckets, now)? {
            if let Some(id) = target {
                self.promote(id)?;
            }
            return Ok(target);
        }
        let mut cursor = self.newest;
        while let Some(id) = cursor {
            let bucket = *self.buckets.get(id)?;
            cursor = bucket.older;
            // An exact hit stops expiry at the original LRU position.
            if bucket.records.earliest_expiry < now
                && !self.expire(pool, id, bucket.records.first, now)?
            {
                continue;
            }
            if Some(id) == target {
                self.promote(id)?;
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    pub(super) fn records(&self, id: BucketId) -> Result<Records<'_, 'a>, Error> {
        Ok(Records {
            rows: &self.rows,
            next: Some(self.buckets.get(id)?.records.first),
        })
    }

    pub(super) fn clear(&mut self, pool: &mut BytePool<'_>) -> Result<(), Error> {
        while let Some(id) = self.newest {
            self.remove(pool, id)?;
        }
        Ok(())
    }
}

pub(super) struct Records<'view, 'storage> {
    rows: &'view Table<'storage, Row>,
    next: Option<RowId>,
}

impl Iterator for Records<'_, '_> {
    type Item = Result<CacheRecord, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let cursor = self.next.take()?;
        Some(self.rows.get(cursor).map(|row| {
            self.next = row.next;
            row.record
        }))
    }
}
