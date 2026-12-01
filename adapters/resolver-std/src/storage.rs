//! Fallible backing storage for each Resolver owner and its transaction scratch.
use gnunet_resolver_service_core::{
    cache::{BucketSlot, CacheBuffers, HostSlot, RecordSlot},
    owner::{self, Buffers, QUERY_BYTES, QuestionBuffers},
    pool::{BlobSlot, BlobStorage, ByteStorage},
    storage::BoundedStorage,
};
use gnunet_types::Error;
/// Metadata capacities and a cache/reply byte budget independent of record width.
#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    /// Client metadata slots.
    pub clients: usize,
    /// Independent active lookup slots.
    pub lookups: usize,
    /// Maximum individual hosts-file aliases.
    pub hosts: usize,
    /// Dynamic cache buckets; use at least 1025 for the upstream eviction threshold.
    pub buckets: usize,
    /// Total dynamic cached record slots.
    pub records: usize,
    /// Ordinary pinned output/query effect slots.
    pub effects: usize,
    /// Aggregate byte limit for names, cached records, and variable reply data.
    pub byte_pool: usize,
}
impl Default for Geometry {
    fn default() -> Self {
        Self {
            clients: 64,
            lookups: 128,
            hosts: 1024,
            buckets: 1025,
            records: 4096,
            effects: 512,
            byte_pool: 8 * 1024 * 1024,
        }
    }
}
fn vec_with<T>(n: usize, f: impl FnMut() -> T) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    v.resize_with(n, f);
    Ok(v)
}

struct QuestionStore {
    slots: Vec<BlobSlot>,
    bytes: Vec<u8>,
    slot_limit: usize,
    byte_limit: usize,
}

impl QuestionStore {
    fn new(geometry: Geometry) -> Result<Self, Error> {
        let slot_limit = QuestionBuffers::slots_for(geometry.lookups, geometry.effects);
        let byte_limit = slot_limit.checked_mul(QUERY_BYTES).ok_or(Error::Overflow)?;
        Ok(Self {
            slots: Vec::new(),
            bytes: Vec::new(),
            slot_limit,
            byte_limit,
        })
    }

    fn buffers(&mut self) -> QuestionBuffers<'_> {
        QuestionBuffers {
            slots: BlobStorage::growable(&mut self.slots, self.slot_limit),
            bytes: ByteStorage::growable(&mut self.bytes, self.byte_limit),
        }
    }
}

/// Host-owned backing borrowed by a live Resolver or its transaction scratch.
pub struct Store {
    geometry: Geometry,
    clients: Vec<owner::ClientSlot>,
    lookups: Vec<owner::LookupSlot>,
    hosts: Vec<HostSlot>,
    buckets: Vec<BucketSlot>,
    records: Vec<RecordSlot>,
    effects: Vec<owner::EffectSlot>,
    questions: Option<QuestionStore>,
    cleanups: Vec<Option<owner::QueryCancellation>>,
    blobs: Vec<BlobSlot>,
    blob_limit: usize,
    bytes: Vec<u8>,
}
impl Store {
    /// Allocate datagram service slots. Lookups, effects, questions and cache grow on demand.
    pub fn new(g: Geometry) -> Result<Self, Error> {
        Self::with_questions(g, Some(QuestionStore::new(g)?))
    }

    /// Allocate service slots for native system DNS with no datagram question pool.
    pub fn new_system(g: Geometry) -> Result<Self, Error> {
        Self::with_questions(g, None)
    }

    fn with_questions(g: Geometry, questions: Option<QuestionStore>) -> Result<Self, Error> {
        let objects = g
            .records
            .checked_mul(3)
            .and_then(|n| n.checked_add(g.hosts.checked_mul(3)?))
            .and_then(|n| n.checked_add(g.buckets))
            .and_then(|n| n.checked_add(g.lookups.checked_mul(2)?))
            .and_then(|n| n.checked_add(g.effects))
            .and_then(|n| n.checked_add(64))
            .ok_or(Error::Overflow)?;
        Ok(Self {
            geometry: g,
            clients: vec_with(g.clients, || owner::ClientSlot::EMPTY)?,
            lookups: Vec::new(),
            hosts: Vec::new(),
            buckets: Vec::new(),
            records: Vec::new(),
            effects: Vec::new(),
            questions,
            cleanups: vec_with(g.lookups, || None)?,
            blobs: Vec::new(),
            blob_limit: objects,
            bytes: Vec::new(),
        })
    }
    /// Borrow the complete live or staging geometry; the Store must outlive it.
    pub fn buffers(&mut self) -> Buffers<'_> {
        Buffers {
            clients: &mut self.clients,
            lookups: BoundedStorage::growable(&mut self.lookups, self.geometry.lookups),
            cache: CacheBuffers {
                hosts: BoundedStorage::growable(&mut self.hosts, self.geometry.hosts),
                buckets: BoundedStorage::growable(&mut self.buckets, self.geometry.buckets),
                records: BoundedStorage::growable(&mut self.records, self.geometry.records),
            },
            effects: BoundedStorage::growable(&mut self.effects, self.geometry.effects),
            questions: self.questions.as_mut().map(QuestionStore::buffers),
            cleanups: &mut self.cleanups,
            blobs: BlobStorage::growable(&mut self.blobs, self.blob_limit),
            bytes: ByteStorage::growable(&mut self.bytes, self.geometry.byte_pool),
        }
    }
}
