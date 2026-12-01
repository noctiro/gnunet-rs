//! Compact cache records and the scoped view handed to readers.

use crate::pool::{BlobId, BlobKey, BytePool, PoolScope};
use gnunet_types::Error;

/// One caller-owned metadata slot for a hosts alias.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HostSlot(pub(super) Option<CacheRecord>);

impl HostSlot {
    /// An unused cell for fixed backing.
    pub const EMPTY: Self = Self(None);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CacheRecord {
    pub(super) owner: BlobKey,
    pub(super) kind: u16,
    pub(super) class: u16,
    pub(super) expires: u64,
    pub(super) data: BlobKey,
    pub(super) target: Option<BlobKey>,
}

impl CacheRecord {
    pub(super) const fn scoped(self, pool: &BytePool<'_>) -> RecordMeta {
        RecordMeta {
            scope: pool.scope(),
            record: self,
        }
    }

    pub(super) fn release(self, pool: &mut BytePool<'_>) -> Result<(), Error> {
        for id in self.keys() {
            pool.release_key(id)?;
        }
        Ok(())
    }

    pub(super) fn keys(self) -> impl Iterator<Item = BlobKey> {
        [Some(self.owner), Some(self.data), self.target]
            .into_iter()
            .flatten()
    }
}

/// Cache record metadata carrying the identity of its original byte pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordMeta {
    scope: PoolScope,
    record: CacheRecord,
}

impl RecordMeta {
    /// Borrow the original record from its pool. Foreign pools and expired
    /// object generations return `StaleGeneration`.
    pub fn view<'p>(self, pool: &'p BytePool<'_>) -> Result<RecordView<'p>, Error> {
        if pool.scope() != self.scope {
            return Err(Error::StaleGeneration);
        }
        let row = self.record;
        Ok(RecordView {
            owner: pool.get_key(row.owner)?,
            kind: row.kind,
            class: row.class,
            expiration: row.expires,
            data: pool.get_key(row.data)?,
            target: row.target.map(|id| pool.get_key(id)).transpose()?,
        })
    }

    pub(crate) const fn kind(self) -> u16 {
        self.record.kind
    }

    pub(crate) const fn data(self) -> BlobId {
        self.scope.bind(self.record.data)
    }

    pub(crate) fn target(self) -> Option<BlobId> {
        self.record.target.map(|key| self.scope.bind(key))
    }
}

/// Borrowed record view valid only until the next mutable operation.
#[derive(Clone, Copy, Debug)]
pub struct RecordView<'a> {
    /// Original native owner name.
    pub owner: &'a [u8],
    /// Lossless type number.
    pub kind: u16,
    /// Original class, never rewritten to IN.
    pub class: u16,
    /// Exact absolute UTC expiration.
    pub expiration: u64,
    /// Raw/complete uncompressed RDATA encoding.
    pub data: &'a [u8],
    /// Native hostname target when represented by this DNS type.
    pub target: Option<&'a [u8]>,
}
