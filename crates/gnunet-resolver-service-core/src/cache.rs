//! Bounded cache using caller metadata and variable-byte objects. The Resolver
//! wraps fallible cache operations in typed transaction scratch. Direct component
//! mutation can be dirty on error; standalone callers must stage it themselves.
mod index;
mod lookup;
mod packet;
mod record;
mod table;

use crate::{
    files::HostsFile,
    lookup::c_prefix,
    pool::{BlobId, BytePool, ReservedBlob},
    storage::{BoundedStorage, Limits},
};
use gnunet_dns::{AbsoluteTime, Idna, Packet, Type, class};
use gnunet_types::Error;
use index::Dynamic;
pub use index::{BucketSlot, RecordSlot};
pub(crate) use lookup::{ReadyLookup, Recency};
pub(crate) use packet::PacketFinish;
use record::CacheRecord;
pub use record::{HostSlot, RecordMeta, RecordView};

/// Source bucket threshold. Insertion can temporarily add a 1025th bucket.
pub const MAX_CACHE: usize = 1024;

/// Borrowed lookup name from a request or a retained stored CNAME/lookup lease.
#[derive(Clone, Copy)]
pub enum NameRef<'a> {
    /// Caller input borrowed for this operation only.
    External(&'a [u8]),
    /// Original retained pool span.
    Stored(BlobId),
}

impl<'a> NameRef<'a> {
    fn bytes<'p>(self, pool: &'p BytePool<'_>) -> Result<&'p [u8], Error>
    where
        'a: 'p,
    {
        match self {
            Self::External(bytes) => Ok(c_prefix(bytes)),
            Self::Stored(id) => pool.get(id),
        }
    }
}

fn bounded_text(bytes: &[u8], limits: Limits) -> Result<&[u8], Error> {
    let bytes = c_prefix(bytes);
    if bytes.len() > limits.max_name_bytes {
        return Err(Error::Capacity);
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
pub(crate) enum PacketAdmission {
    Stub,
    Native,
}

pub(crate) struct ReservedQueryName<'cache, 'storage> {
    name: ReservedBlob<'cache>,
    index: &'cache mut Dynamic<'storage>,
    recency: [Recency; 2],
}

impl<'cache> ReservedQueryName<'cache, '_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.name.bytes()
    }

    pub(crate) fn commit_recency(self) -> Result<ReservedBlob<'cache>, Error> {
        lookup::publish_recency(self.index, self.recency)?;
        Ok(self.name)
    }
}

/// Lookup result. Follow transfers one retained target lease to its caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hit {
    /// No matching supported row.
    Miss,
    /// Matching rows were emitted; owner appends one END.
    Rows,
    /// Owned original native target lease, before owner-name filtering.
    Follow(BlobId),
}
/// Caller-owned logical cache buffers, independently allocated from payload bytes.
pub struct CacheBuffers<'a> {
    /// Independent hosts aliases.
    pub hosts: BoundedStorage<'a, HostSlot>,
    /// Dynamic queried-name buckets.
    pub buckets: BoundedStorage<'a, BucketSlot>,
    /// Shared dynamic record metadata.
    pub records: BoundedStorage<'a, RecordSlot>,
}

impl<'a> CacheBuffers<'a> {
    /// Borrow fixed cache metadata without an allocator.
    pub fn fixed(
        hosts: &'a mut [HostSlot],
        buckets: &'a mut [BucketSlot],
        records: &'a mut [RecordSlot],
    ) -> Self {
        Self {
            hosts: hosts.into(),
            buckets: buckets.into(),
            records: records.into(),
        }
    }
}

/// Borrowed pure cache, including its one logical variable-byte pool.
pub struct Cache<'a> {
    pub(crate) pool: BytePool<'a>,
    hosts: BoundedStorage<'a, HostSlot>,
    host_count: usize,
    dynamic: Dynamic<'a>,
    limits: Limits,
}
impl PartialEq for Cache<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.same_geometry(o)
            && self.pool == o.pool
            && self.hosts.as_slice()[..self.host_count] == o.hosts.as_slice()[..o.host_count]
            && self.dynamic == o.dynamic
    }
}
impl Eq for Cache<'_> {}
impl<'a> Cache<'a> {
    /// Initialize borrowed metadata. All mutation errors may leave this staging
    /// cache dirty; the outer service transaction preserves its original owner.
    pub fn new(
        buffers: CacheBuffers<'a>,
        pool: BytePool<'a>,
        limits: Limits,
    ) -> Result<Self, Error> {
        let limits = limits.validate()?;
        buffers.hosts.validate_capacity()?;
        Ok(Self {
            pool,
            hosts: buffers.hosts,
            host_count: 0,
            dynamic: Dynamic::new(buffers.buckets, buffers.records)?,
            limits,
        })
    }
    pub(crate) fn same_geometry(&self, o: &Self) -> bool {
        self.hosts.capacity() == o.hosts.capacity()
            && self.dynamic.same_geometry(&o.dynamic)
            && self.pool.same_geometry(&o.pool)
            && self.limits == o.limits
    }
    pub(crate) fn copy_from(&mut self, o: &Self) -> Result<(), Error> {
        if !self.same_geometry(o) {
            return Err(Error::Capacity);
        }
        self.pool.copy_from(&o.pool)?;
        self.dynamic.copy_from(&o.dynamic)?;
        self.copy_hosts(o.host_rows())
    }

    fn host_rows(&self) -> &[HostSlot] {
        &self.hosts.as_slice()[..self.host_count]
    }

    fn copy_hosts(&mut self, hosts: &[HostSlot]) -> Result<(), Error> {
        self.hosts.prepare(hosts.len(), HostSlot::EMPTY)?;
        self.hosts.as_mut_slice()[..hosts.len()].copy_from_slice(hosts);
        self.host_count = hosts.len();
        Ok(())
    }

    pub(crate) fn reset_epoch(&mut self, epoch: u64) {
        self.pool.reset_epoch(epoch);
        self.host_count = 0;
        self.dynamic.reset();
    }

    pub(crate) fn discard_until_reset(&mut self) {
        self.host_count = 0;
        self.dynamic.reset();
        self.pool.discard_until_reset();
    }
    /// Number of dynamic queried-name buckets.
    pub fn bucket_count(&self) -> usize {
        self.dynamic.bucket_count()
    }
    /// Number of retained dynamic records, including unsupported/duplicate data.
    pub fn record_count(&self) -> usize {
        self.dynamic.record_count()
    }
    /// Independent native hosts alias count.
    pub fn host_count(&self) -> usize {
        self.host_count
    }
    /// Actual variable payload bytes, counted once despite multiple retained pins.
    pub fn live_bytes(&self) -> usize {
        self.pool.live_bytes()
    }
    /// Aggregate caller byte capacity.
    pub fn byte_capacity(&self) -> usize {
        self.pool.capacity()
    }
    /// Original small-slot capacity for logical variable-byte objects.
    pub fn blob_capacity(&self) -> usize {
        self.pool.slot_capacity()
    }
    pub(crate) fn name<'n>(&'n self, n: NameRef<'n>) -> Result<&'n [u8], Error> {
        n.bytes(&self.pool)
    }
    pub(crate) fn text(&mut self, bytes: &[u8]) -> Result<BlobId, Error> {
        Ok(self.reserve_text(bytes)?.publish())
    }
    pub(crate) fn reserve_text(&mut self, bytes: &[u8]) -> Result<ReservedBlob<'_>, Error> {
        self.pool.reserve_copy(bounded_text(bytes, self.limits)?)
    }

    pub(crate) fn reserve_query_name<'cache>(
        &'cache mut self,
        bytes: &[u8],
        recency: [Recency; 2],
    ) -> Result<ReservedQueryName<'cache, 'a>, Error> {
        Ok(ReservedQueryName {
            name: self.pool.reserve_copy(bounded_text(bytes, self.limits)?)?,
            index: &mut self.dynamic,
            recency,
        })
    }
    fn raw_record(&mut self, record: RecordView<'_>) -> Result<CacheRecord, Error> {
        let RecordView {
            owner,
            kind,
            class,
            expiration: expires,
            data: bytes,
            target,
        } = record;
        if bytes.len() > self.limits.max_record_bytes {
            return Err(Error::Capacity);
        }
        let mut append = self.pool.append();
        let owner = append.copy(bounded_text(owner, self.limits)?)?;
        let data = append.copy(bytes)?;
        let target = target
            .map(|name| append.copy(bounded_text(name, self.limits)?))
            .transpose()?;
        append.publish(None)?;
        Ok(CacheRecord {
            owner,
            kind,
            class,
            expires,
            data,
            target,
        })
    }
    /// Borrow an original record payload; it cannot outlive mutable pool access.
    pub fn view(&self, r: RecordMeta) -> Result<RecordView<'_>, Error> {
        r.view(&self.pool)
    }
    /// Source-exact hosts parsing into forever IN raw A/AAAA entries.
    pub fn load_hosts(&mut self, bytes: &[u8]) -> Result<(), Error> {
        for h in HostsFile::new(bytes) {
            self.hosts.prepare(self.host_count + 1, HostSlot::EMPTY)?;
            let (kind, bytes, len) = match h.address {
                core::net::IpAddr::V4(ip) => {
                    let mut b = [0; 16];
                    b[..4].copy_from_slice(&ip.octets());
                    (Type::A.0, b, 4)
                }
                core::net::IpAddr::V6(ip) => (Type::AAAA.0, ip.octets(), 16),
            };
            let r = self.raw_record(RecordView {
                owner: h.alias,
                kind,
                class: class::INTERNET,
                expiration: AbsoluteTime::NEVER.as_micros(),
                data: &bytes[..len],
                target: None,
            })?;
            self.hosts.as_mut_slice()[self.host_count] = HostSlot(Some(r));
            self.host_count += 1;
        }
        Ok(())
    }

    /// Evict old dynamic buckets until the source's pre-packet limit is met.
    pub fn begin_batch(&mut self) -> Result<(), Error> {
        self.dynamic.begin_batch(&mut self.pool)
    }

    pub(crate) fn insert_packet(
        &mut self,
        key: BlobId,
        packet: Packet<'_, '_>,
        admission: PacketAdmission,
        idna: &impl Idna,
        work: &mut [u8],
    ) -> Result<(), Error> {
        let count = packet.answers.len() + packet.authority.len() + packet.additional.len();
        if count == 0 {
            return Ok(());
        }
        let key = self.pool.scope().key(key)?;
        let mut batch = match admission {
            PacketAdmission::Stub => {
                self.begin_batch()?;
                self.dynamic.batch(&self.pool, key)?
            }
            PacketAdmission::Native => self.dynamic.prepare_native(&mut self.pool, key, count)?,
        };
        for &record in packet
            .answers
            .iter()
            .chain(packet.authority)
            .chain(packet.additional)
        {
            let mut storage = self.pool.append();
            let record = packet::project(&mut storage, self.limits, record, idna, work)?;
            storage.publish(None)?;
            self.dynamic.prepend(&mut self.pool, &mut batch, record)?;
        }
        Ok(())
    }
    /// Test/embedding native-record insertion. The service result path projects
    /// actual parsed records instead; this does not invent official config keys.
    pub fn insert_raw(&mut self, key: &[u8], record: RecordView<'_>) -> Result<(), Error> {
        let key = self.pool.copy_key(bounded_text(key, self.limits)?)?;
        let r = self.raw_record(record)?;
        let mut batch = self.dynamic.batch(&self.pool, key)?;
        self.dynamic.prepend(&mut self.pool, &mut batch, r)?;
        self.pool.release_key(key)
    }
    /// Borrow the retained target returned by Hit::Follow.
    pub fn follow_text(&self, id: BlobId) -> Result<&[u8], Error> {
        self.pool.get(id)
    }
    /// Release exactly the target pin transferred by Hit::Follow, after copying
    /// or handing it to the next lookup owner.
    pub fn release_follow(&mut self, id: BlobId) -> Result<(), Error> {
        self.pool.release(id)
    }
    /// Reclaim owned cache pins only; separately queued outputs retain theirs.
    pub fn clear(&mut self) -> Result<(), Error> {
        while self.host_count != 0 {
            self.host_count -= 1;
            let r = self.hosts.as_mut_slice()[self.host_count]
                .0
                .take()
                .ok_or(Error::Malformed)?;
            r.release(&mut self.pool)?;
        }
        self.clear_dynamic()
    }
    /// Reclaim the current network's cache pins, retaining machine hosts and
    /// any results independently pinned by an admitted output.
    pub fn clear_dynamic(&mut self) -> Result<(), Error> {
        self.dynamic.clear(&mut self.pool)
    }
}
