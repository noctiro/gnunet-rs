//! Bounded real BLOCK groups or unchanged opaque peer filter bytes.
use super::super::{Blocks, ValidatedReply};
use alloc::{boxed::Box, vec::Vec};
use gnunet_block::{
    GroupState, ReplyEvaluation,
    bloom::{BloomGroup, OwnedBloomGroup},
};
use gnunet_types::Error;

/// One original route's owned group. It carries no peer/query authority.
#[derive(Debug)]
pub struct Filter {
    body: FilterBody,
    // Exact hashes are local route metadata, independent of the wire group.
    seen: Vec<[u8; 64]>,
    seen_limit: usize,
}

#[derive(Debug)]
enum FilterBody {
    Absent,
    Bloom(OwnedBloomGroup),
    // An unknown plugin's bytes never acquire our nonce or filter layout.
    Opaque(Box<[u8]>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReplyMatch {
    More,
    Last,
}

impl ReplyMatch {
    pub(super) fn continuation(self, filter: Filter) -> Option<Filter> {
        match self {
            Self::More => Some(filter),
            Self::Last => None,
        }
    }
}

impl Filter {
    fn new(body: FilterBody) -> Self {
        Self {
            body,
            seen: Vec::new(),
            seen_limit: 0,
        }
    }

    /// Copy a supplied BLOCK group with its original configuration and bits.
    ///
    /// # Errors
    /// Returns a resource error if the group cannot be allocated.
    pub fn from_group(group: Option<&BloomGroup<'_>>) -> Result<Self, Error> {
        let group = group.map(OwnedBloomGroup::from_group).transpose()?;
        Ok(Self::from_owned_group(group))
    }

    pub(in crate::service) fn from_owned_group(group: Option<OwnedBloomGroup>) -> Self {
        Self::new(group.map_or(FilterBody::Absent, FilterBody::Bloom))
    }

    pub(super) fn opaque(raw: &[u8]) -> Result<Self, Error> {
        Ok(Self::new(FilterBody::Opaque(
            super::copy(raw)?.into_boxed_slice(),
        )))
    }
    pub(super) fn set_seen_limit(&mut self, limit: usize) {
        self.seen_limit = limit;
    }
    fn is_opaque(&self) -> bool {
        matches!(self.body, FilterBody::Opaque(_))
    }
    fn has_seen(&self, hash: &[u8; 64]) -> bool {
        self.seen.contains(hash)
    }
    pub(super) fn should_record_seen(&self, hash: &[u8; 64]) -> Result<bool, Error> {
        if self.has_seen(hash) {
            Ok(false)
        } else if self.seen.len() == self.seen_limit {
            Err(Error::Capacity)
        } else {
            Ok(true)
        }
    }
    pub(super) fn reserve_seen(&mut self) -> Result<(), Error> {
        let needed = self.seen.len().checked_add(1).ok_or(Error::Capacity)?;
        super::super::reserve_rows(&mut self.seen, needed, self.seen_limit)
    }
    pub(super) fn record_seen(&mut self, hash: [u8; 64]) {
        debug_assert!(self.seen.len() < self.seen_limit && self.seen.len() < self.seen.capacity());
        self.seen.push(hash);
    }
    fn mark_exact(&mut self, hash: &[u8; 64]) -> Result<(), Error> {
        if self.should_record_seen(hash)? {
            self.reserve_seen()?;
            self.record_seen(*hash);
        }
        Ok(())
    }
    pub(super) fn duplicate(&self) -> Result<Self, Error> {
        let body = match &self.body {
            FilterBody::Absent => FilterBody::Absent,
            FilterBody::Bloom(group) => FilterBody::Bloom(group.try_duplicate()?),
            FilterBody::Opaque(raw) => FilterBody::Opaque(super::copy(raw)?.into_boxed_slice()),
        };
        Ok(Self {
            body,
            seen: super::copy_hashes(&self.seen)?,
            seen_limit: self.seen_limit,
        })
    }
    /// Keep the original until a matching result has been admitted for output.
    pub(super) fn stage_reply(
        &self,
        blocks: &mut impl NetworkBlocks,
        requested: u32,
        candidate: ValidatedReply<'_>,
        hash: &[u8; 64],
    ) -> Result<Option<(ReplyMatch, Self)>, Error> {
        if self.has_seen(hash) {
            return Ok(None);
        }
        let mut filter = self.duplicate()?;
        Ok(filter
            .evaluate_unseen(blocks, requested, candidate, hash)?
            .map(|found| (found, filter)))
    }

    /// Reuse an already staged filter across a batch of cache replies.
    pub(super) fn evaluate_reply(
        &mut self,
        blocks: &mut impl NetworkBlocks,
        requested: u32,
        candidate: ValidatedReply<'_>,
        hash: &[u8; 64],
    ) -> Result<Option<ReplyMatch>, Error> {
        if self.has_seen(hash) {
            return Ok(None);
        }
        self.evaluate_unseen(blocks, requested, candidate, hash)
    }

    fn evaluate_unseen(
        &mut self,
        blocks: &mut impl NetworkBlocks,
        requested: u32,
        candidate: ValidatedReply<'_>,
        hash: &[u8; 64],
    ) -> Result<Option<ReplyMatch>, Error> {
        let evaluation = match blocks.filtered_reply(requested, candidate, self)? {
            ReplyEvaluation::Unsupported => return Err(Error::Unsupported),
            ReplyEvaluation::Last if requested != 0 => ReplyMatch::Last,
            ReplyEvaluation::More | ReplyEvaluation::Last => ReplyMatch::More,
            _ => return Ok(None),
        };
        if self.is_opaque() {
            self.mark_exact(hash)?;
        }
        Ok(Some(evaluation))
    }
    /// Borrow the current BLOCK group with its original configuration.
    pub fn bloom(&mut self) -> Option<BloomGroup<'_>> {
        match &mut self.body {
            FilterBody::Bloom(group) => Some(group.as_group_mut()),
            FilterBody::Absent | FilterBody::Opaque(_) => None,
        }
    }
    pub(super) fn as_serialized(&self) -> Result<&[u8], Error> {
        match &self.body {
            FilterBody::Absent => Ok(&[]),
            FilterBody::Bloom(group) => group.as_serialized(),
            FilterBody::Opaque(raw) => Ok(raw),
        }
    }
    pub(super) fn mark(&mut self, hash: &[u8; 64]) -> Result<(), Error> {
        if self.is_opaque() {
            return self.mark_exact(hash);
        }
        if let Some(mut group) = self.bloom() {
            group.mark_seen(core::slice::from_ref(hash));
        }
        Ok(())
    }
    pub(super) fn merge(&mut self, old: &Self) -> Result<(), Error> {
        for hash in &old.seen {
            self.mark_exact(hash)?;
        }
        if let (FilterBody::Bloom(left), FilterBody::Bloom(right)) = (&mut self.body, &old.body) {
            // An incompatible old filter is discarded when the incoming route commits.
            left.merge_from(right)?;
        }
        Ok(())
    }
}
/// Validation of an incoming block whose wire envelope does not assert its key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyedValidity {
    /// Valid data with its plugin-derived or permitted fallback key.
    Valid([u8; 64]),
    /// Invalid data, or no key when the caller requires a derived one.
    Invalid,
    /// An installed handler cannot validate this block.
    Unsupported,
}

/// Configured BLOCK operations needed by peer routing.
pub trait NetworkBlocks: Blocks {
    /// Validate the candidate and associate it with its plugin-derived key.
    /// Use `fallback` only for a handler that explicitly has no key binding.
    fn validate_derived(
        &mut self,
        kind: u32,
        payload: &[u8],
        fallback: Option<&[u8; 64]>,
        now: u64,
    ) -> Result<KeyedValidity, Error>;
    /// Restore/create an actual plugin group using the exact received raw bytes.
    fn filter(
        &mut self,
        kind: u32,
        raw: Option<&[u8]>,
        storage_bytes: usize,
        nonce: u32,
    ) -> Result<Filter, Error>;
    /// Check a validated candidate while updating only this original group.
    /// The request carries the digest of the unchanged candidate payload.
    /// ANY query rejection for this concrete candidate is Irrelevant only;
    /// real provider/operation failures must not become opaque acceptance.
    fn filtered_reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
        filter: &mut Filter,
    ) -> Result<ReplyEvaluation, Error>;
}
