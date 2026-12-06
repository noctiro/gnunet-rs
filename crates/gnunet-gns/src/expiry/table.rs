//! Bounded placement and exact-content matching for expiry observations.

use crate::Error;
use core::num::{NonZeroU64, NonZeroUsize};
use core::ops::Range;
use gnunet_gnscrypto::Block;

/// The hint narrows the search. Only a matching digest supplies evidence.
#[derive(Clone, Copy)]
pub(crate) struct Witness {
    pub(super) hint: u64,
    pub(super) digest: [u8; 64],
    pub(super) first_expired: NonZeroU64,
}

impl Witness {
    pub(super) fn key(&self) -> (u64, &[u8; 64]) {
        (self.hint, &self.digest)
    }
}

pub(super) const BUCKET_WIDTH: usize = 4;

pub(super) struct Layout {
    buckets: usize,
    base: usize,
    extra: usize,
}

impl Layout {
    pub(super) fn new(capacity: NonZeroUsize) -> Self {
        let capacity = capacity.get();
        let buckets = capacity.div_ceil(BUCKET_WIDTH);
        Self {
            buckets,
            base: capacity / buckets,
            extra: capacity % buckets,
        }
    }

    pub(super) fn bucket(&self, hint: u64) -> Result<Range<usize>, Error> {
        let buckets = u64::try_from(self.buckets).map_err(|_| Error::Overflow)?;
        let index = usize::try_from(hint % buckets).map_err(|_| Error::Overflow)?;
        Ok(self.range(index))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn ranges(&self) -> impl Iterator<Item = Range<usize>> {
        (0..self.buckets).map(|index| self.range(index))
    }

    fn range(&self, index: usize) -> Range<usize> {
        let start = index * self.base + index.min(self.extra);
        let len = self.base + usize::from(index < self.extra);
        start..start + len
    }
}

pub(super) enum Placement {
    Existing(usize),
    New(Range<usize>),
}

impl Placement {
    pub(super) fn select(
        self,
        history: &[Option<Witness>],
        mut can_evict: impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        let bucket = match self {
            Self::Existing(index) => return Some(index),
            Self::New(bucket) => bucket,
        };
        let mut oldest = None;
        for index in bucket {
            let Some(witness) = &history[index] else {
                return Some(index);
            };
            let key = (witness.first_expired, witness.key());
            if can_evict(index) && oldest.is_none_or(|(oldest_key, _)| key < oldest_key) {
                oldest = Some((key, index));
            }
        }
        oldest.map(|(_, index)| index)
    }
}

pub(super) struct Probe {
    bucket: Range<usize>,
    hint: u64,
    digest: Option<[u8; 64]>,
    matched: Option<(usize, NonZeroU64)>,
}

impl Probe {
    pub(super) fn find(
        history: &[Option<Witness>],
        wire: Block<'_>,
        expiration: u64,
    ) -> Result<Option<Self>, Error> {
        let Some(capacity) = NonZeroUsize::new(history.len()) else {
            return Ok(None);
        };
        let signer = wire.derived_public_key()?;
        let hint = u64::from_be_bytes(signer[..8].try_into().map_err(|_| Error::Malformed)?)
            ^ expiration
            ^ expiration.rotate_right(32);
        let bucket = Layout::new(capacity).bucket(hint)?;
        let mut digest = None;
        let matched = bucket.clone().find_map(|index| {
            let witness = history[index].as_ref()?;
            (witness.hint == hint
                && witness.digest == *digest.get_or_insert_with(|| wire.content_digest()))
            .then_some((index, witness.first_expired))
        });
        Ok(Some(Self {
            bucket,
            hint,
            digest,
            matched,
        }))
    }

    pub(super) fn known(&self) -> u64 {
        self.matched.map_or(0, |(_, time)| time.get())
    }

    #[cfg(feature = "alloc")]
    pub(super) fn matched_index(&self) -> Option<usize> {
        self.matched.map(|(index, _)| index)
    }

    pub(super) fn observe(
        self,
        wire: Block<'_>,
        first_expired: NonZeroU64,
    ) -> (Placement, Witness) {
        let placement = self.matched.map_or_else(
            || Placement::New(self.bucket),
            |(index, _)| Placement::Existing(index),
        );
        let witness = Witness {
            hint: self.hint,
            digest: self.digest.unwrap_or_else(|| wire.content_digest()),
            first_expired,
        };
        (placement, witness)
    }
}
