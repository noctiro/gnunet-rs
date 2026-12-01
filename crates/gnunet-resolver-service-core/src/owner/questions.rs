//! Exact wire bytes owned by a queued or leased DNS start.

use crate::{
    pool::{
        BlobId, BlobSlot, BlobStorage, BytePool, ByteStorage, ReleaseBatch, ReservedBlob,
        ReservedReleases,
    },
    storage::TextScratch,
};
use core::mem::size_of;
use gnunet_dns::{
    AbsoluteTime, Arena, Flags, HEADER_LEN, Idna, Limits, MAX_WIRE_NAME_LENGTH, Name, Packet,
    Query, Type, class,
};
use gnunet_types::Error;

/// Maximum wire length of one DNS question with its packet header.
pub const QUERY_BYTES: usize = HEADER_LEN + MAX_WIRE_NAME_LENGTH + 2 * size_of::<u16>();

/// Caller storage for queued and leased datagram starts, independent of cache capacity.
#[derive(Debug)]
pub struct QuestionBuffers<'a> {
    /// Metadata for each original outbound question.
    pub slots: BlobStorage<'a>,
    /// Aggregate space for their encoded bytes.
    pub bytes: ByteStorage<'a>,
}

impl<'a> QuestionBuffers<'a> {
    /// Borrow fixed metadata and byte slices without an allocator.
    pub fn fixed(slots: &'a mut [BlobSlot], bytes: &'a mut [u8]) -> Self {
        Self {
            slots: BlobStorage::fixed(slots),
            bytes: ByteStorage::fixed(bytes),
        }
    }

    /// Number of objects sufficient for every queued start and one held lease.
    /// An admitted A lease can still be held when the AAAA start is queued.
    pub const fn slots_for(lookups: usize, effects: usize) -> usize {
        let queued = if lookups < effects { lookups } else { effects };
        queued.saturating_add(1)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Question {
    id: BlobId,
    pub(super) kind: u16,
}

pub(super) struct ReservedQuestion<'a> {
    bytes: ReservedBlob<'a>,
    kind: u16,
}

impl ReservedQuestion<'_> {
    pub(super) fn publish(self) -> Question {
        Question {
            id: self.bytes.publish(),
            kind: self.kind,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Questions<'a>(Option<BytePool<'a>>);

impl<'a> Questions<'a> {
    pub(super) fn new(buffers: Option<QuestionBuffers<'a>>, epoch: u64) -> Result<Self, Error> {
        Ok(Self(
            buffers
                .map(|buffers| BytePool::with_storage(buffers.slots, buffers.bytes, epoch))
                .transpose()?,
        ))
    }

    pub(super) fn same_geometry(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(pool), Some(other)) => pool.same_geometry(other),
            (None, None) => true,
            _ => false,
        }
    }

    pub(super) fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        match (&mut self.0, &other.0) {
            (Some(pool), Some(other)) => pool.copy_from(other),
            (None, None) => Ok(()),
            _ => Err(Error::Capacity),
        }
    }

    pub(super) fn reset_epoch(&mut self, epoch: u64) {
        if let Some(pool) = self.0.as_mut() {
            pool.reset_epoch(epoch);
        }
    }

    pub(super) fn discard_until_reset(&mut self) {
        if let Some(pool) = self.0.as_mut() {
            pool.discard_until_reset();
        }
    }

    pub(super) fn pack(
        &mut self,
        name: &[u8],
        kind: u16,
        transaction_id: [u8; 2],
        idna: &impl Idna,
        text: &mut TextScratch<'_>,
    ) -> Result<Question, Error> {
        Ok(self
            .reserve(name, kind, transaction_id, idna, text)?
            .publish())
    }

    pub(super) fn reserve(
        &mut self,
        name: &[u8],
        kind: u16,
        transaction_id: [u8; 2],
        idna: &impl Idna,
        text: &mut TextScratch<'_>,
    ) -> Result<ReservedQuestion<'_>, Error> {
        let pool = self.0.as_mut().ok_or(Error::Unavailable)?;
        let mut arena = Arena::new(text.wire_name);
        let name = Name::from_native_text(name, idna, text.work, &mut arena, Limits::DNS)?;
        let q = [Query {
            name,
            kind: Type(kind),
            class: class::INTERNET,
        }];
        let flags = Flags::default().with_recursion_desired(true).bits();
        let packet = Packet::new(transaction_id, flags, &q, &[], &[], &[]);
        let mut bytes = [0; QUERY_BYTES];
        let len = packet.encode(AbsoluteTime::UNIX_EPOCH, &mut bytes)?;
        let bytes = pool.reserve_copy(&bytes[..len])?;
        Ok(ReservedQuestion { bytes, kind })
    }

    pub(super) fn bytes(&self, question: Question) -> Result<&[u8], Error> {
        self.0.as_ref().ok_or(Error::Malformed)?.get(question.id)
    }

    pub(super) fn release(&mut self, question: Question) -> Result<(), Error> {
        self.0
            .as_mut()
            .ok_or(Error::Malformed)?
            .release(question.id)
    }

    pub(super) fn reserve_releases(
        &mut self,
        questions: [Option<Question>; 2],
    ) -> Result<Option<ReservedReleases<'_, 'a, 2>>, Error> {
        if questions.iter().all(Option::is_none) {
            return Ok(None);
        }
        let pool = self.0.as_mut().ok_or(Error::Malformed)?;
        Ok(Some(
            pool.reserve_releases(questions.map(|q| q.map(|q| q.id)))?,
        ))
    }

    pub(super) fn reserve_release_batch(
        &mut self,
        questions: impl Iterator<Item = Question> + Clone,
    ) -> Result<Option<ReleaseBatch<'_, 'a, impl Iterator<Item = BlobId> + Clone>>, Error> {
        let ids = questions.map(|question| question.id);
        match self.0.as_mut() {
            Some(pool) => Ok(Some(pool.reserve_release_batch(ids)?)),
            None if ids.clone().next().is_none() => Ok(None),
            None => Err(Error::Malformed),
        }
    }
}
