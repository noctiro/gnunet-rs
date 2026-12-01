//! Bounded missed message keys grouped by their receive chain.
use super::keys::{self, Secret};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{num::NonZeroUsize, ops::Range};
use gnunet_types::Error;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ChainIndex(NonZeroUsize);

impl ChainIndex {
    fn new(index: usize) -> Option<Self> {
        NonZeroUsize::new(index.checked_add(1)?).map(Self)
    }

    fn index(self) -> usize {
        self.0.get() - 1
    }
}

pub(super) struct MessageIndex(usize);

#[derive(Clone)]
struct Skipped {
    message: Secret,
    chain: ChainIndex,
    number: u32,
}

#[derive(Clone)]
pub(super) struct Chain {
    pub(super) header: Secret,
    pub(super) ratchet: [u8; 32],
    messages: NonZeroUsize,
}

/// One opaque slot for a missed message key.
#[derive(Default)]
pub struct SkippedSlot(Option<Skipped>);

impl SkippedSlot {
    /// Empty fixed storage.
    #[must_use]
    pub const fn new() -> Self {
        Self(None)
    }
}

/// One opaque slot for the shared header key of a chain with missed messages.
#[derive(Default)]
pub struct SkippedChainSlot(Option<Chain>);

impl SkippedChainSlot {
    /// Empty fixed storage.
    #[must_use]
    pub const fn new() -> Self {
        Self(None)
    }
}

enum Backing<'slots> {
    Borrowed {
        skipped: &'slots mut [SkippedSlot],
        chains: &'slots mut [SkippedChainSlot],
    },
    #[cfg(feature = "alloc")]
    Owned {
        limit: usize,
        skipped: Vec<SkippedSlot>,
        chains: Vec<SkippedChainSlot>,
    },
}

impl Backing<'_> {
    fn buffers(&self) -> (&[SkippedSlot], &[SkippedChainSlot]) {
        match self {
            Self::Borrowed { skipped, chains } => (skipped, chains),
            #[cfg(feature = "alloc")]
            Self::Owned {
                skipped, chains, ..
            } => (skipped, chains),
        }
    }

    fn buffers_mut(&mut self) -> (&mut [SkippedSlot], &mut [SkippedChainSlot]) {
        match self {
            Self::Borrowed { skipped, chains } => (skipped, chains),
            #[cfg(feature = "alloc")]
            Self::Owned {
                skipped, chains, ..
            } => (skipped, chains),
        }
    }

    fn reserve_messages(&mut self, required: usize) -> Result<(), Error> {
        match self {
            Self::Borrowed { skipped, .. } if required > skipped.len() => Err(Error::Capacity),
            Self::Borrowed { .. } => Ok(()),
            #[cfg(feature = "alloc")]
            Self::Owned { skipped, limit, .. } => {
                grow(skipped, required, *limit, |source, target| {
                    transfer(&mut source.0, &mut target.0);
                })
            }
        }
    }

    fn reserve_chains(&mut self, required: usize) -> Result<(), Error> {
        match self {
            Self::Borrowed { chains, .. } if required > chains.len() => Err(Error::Capacity),
            Self::Borrowed { .. } => Ok(()),
            #[cfg(feature = "alloc")]
            Self::Owned { chains, limit, .. } => {
                grow(chains, required, *limit, |source, target| {
                    transfer(&mut source.0, &mut target.0);
                })
            }
        }
    }

    fn reset(&mut self) {
        #[cfg(feature = "alloc")]
        if let Self::Owned {
            skipped, chains, ..
        } = self
        {
            *skipped = Vec::new();
            *chains = Vec::new();
        }
    }
}

#[cfg(feature = "alloc")]
fn grow<T: Default>(
    slots: &mut Vec<T>,
    required: usize,
    limit: usize,
    mut relocate: impl FnMut(&mut T, &mut T),
) -> Result<(), Error> {
    if required > limit {
        return Err(Error::Capacity);
    }
    if required <= slots.len() {
        return Ok(());
    }
    let capacity = slots.len().saturating_mul(2).max(required).min(limit);
    let mut next = Vec::new();
    next.try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    next.resize_with(capacity, T::default);
    for (source, target) in slots.iter_mut().zip(&mut next) {
        relocate(source, target);
    }
    *slots = next;
    Ok(())
}

// Copy into a new owner, then drop the keys at their original address. A
// move alone or a Vec realloc could leave the original secret bytes behind.
fn transfer<T: Clone>(source: &mut Option<T>, target: &mut Option<T>) {
    *target = source.clone();
    *source = None;
}

/// Bounded skipped-key storage for one session. Message slots form a dense
/// prefix; each references the shared header key of its original receive chain.
pub struct Storage<'slots> {
    backing: Backing<'slots>,
    retained: usize,
    current: Option<ChainIndex>,
}

impl<'slots> Storage<'slots> {
    /// Use empty message and chain slots without allocating. A chain uses one
    /// slot while any of its missed messages is retained. The two capacities
    /// independently bound received gaps; neither bound causes key eviction.
    pub fn borrowed(
        skipped: &'slots mut [SkippedSlot],
        chains: &'slots mut [SkippedChainSlot],
    ) -> Result<Self, Error> {
        if skipped.iter().any(|slot| slot.0.is_some()) || chains.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Conflict);
        }
        Ok(Self {
            backing: Backing::Borrowed { skipped, chains },
            retained: 0,
            current: None,
        })
    }

    /// Grow message and chain buffers only when a receive gap needs them.
    /// At most `limit` missed messages and their distinct chains are retained.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(limit: usize) -> Self {
        Self {
            backing: Backing::Owned {
                limit,
                skipped: Vec::new(),
                chains: Vec::new(),
            },
            retained: 0,
            current: None,
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.retained
    }

    #[cfg(all(test, feature = "alloc"))]
    pub(super) fn is_unallocated(&self) -> bool {
        let (skipped, chains) = self.backing.buffers();
        skipped.is_empty() && chains.is_empty()
    }

    pub(super) fn historical_chains(&self) -> impl Iterator<Item = (ChainIndex, &Chain)> {
        self.backing
            .buffers()
            .1
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let index = ChainIndex::new(i)?;
                (self.current != Some(index)).then_some((index, slot.0.as_ref()?))
            })
    }

    pub(super) fn current_message(&self, number: u32) -> Option<MessageIndex> {
        self.message(self.current?, number)
    }

    pub(super) fn message(&self, chain: ChainIndex, number: u32) -> Option<MessageIndex> {
        self.messages()
            .iter()
            .position(|slot| {
                slot.0
                    .as_ref()
                    .is_some_and(|key| key.chain == chain && key.number == number)
            })
            .map(MessageIndex)
    }

    fn messages(&self) -> &[SkippedSlot] {
        &self.backing.buffers().0[..self.retained]
    }

    pub(super) fn consume_after(
        &mut self,
        index: MessageIndex,
        validate: impl FnOnce(&Secret) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let key = self
            .messages()
            .get(index.0)
            .and_then(|slot| slot.0.as_ref())
            .ok_or(Error::Stale)?;
        let chain = key.chain;
        validate(&key.message)?;
        self.remove(index.0, chain);
        Ok(())
    }

    fn remove(&mut self, index: usize, chain: ChainIndex) {
        let last = self.retained - 1;
        let (skipped, chains) = self.backing.buffers_mut();
        skipped[index].0 = None;
        if index != last {
            let (head, tail) = skipped.split_at_mut(last);
            transfer(&mut tail[0].0, &mut head[index].0);
        }
        self.retained = last;
        let slot = &mut chains[chain.index()].0;
        if let Some(key_chain) = slot {
            if let Some(remaining) = NonZeroUsize::new(key_chain.messages.get() - 1) {
                key_chain.messages = remaining;
            } else {
                *slot = None;
                if self.current == Some(chain) {
                    self.current = None;
                }
            }
        }
    }

    pub(super) fn clear(&mut self) -> usize {
        let count = core::mem::take(&mut self.retained);
        if count != 0 {
            let (skipped, chains) = self.backing.buffers_mut();
            for slot in &mut skipped[..count] {
                slot.0 = None;
            }
            for slot in chains {
                slot.0 = None;
            }
        }
        self.current = None;
        count
    }

    pub(super) fn reset(&mut self) {
        self.clear();
        self.backing.reset();
    }

    pub(super) fn stage(&mut self) -> Staged<'_, 'slots> {
        Staged {
            retained: self.retained,
            current: self.current,
            storage: self,
            committed: false,
        }
    }

    fn reserve_chain(&mut self) -> Result<ChainIndex, Error> {
        if let Some(current) = self.current {
            return Ok(current);
        }
        let chains = self.backing.buffers().1;
        if let Some(index) = chains.iter().position(|slot| slot.0.is_none()) {
            return ChainIndex::new(index).ok_or(Error::Overflow);
        }
        let index = chains.len();
        self.backing
            .reserve_chains(index.checked_add(1).ok_or(Error::Overflow)?)?;
        ChainIndex::new(index).ok_or(Error::Overflow)
    }

    fn append(
        &mut self,
        chain: ChainIndex,
        header: &Secret,
        ratchet: &[u8; 32],
        number: u32,
        message: Secret,
    ) {
        let (skipped, chains) = self.backing.buffers_mut();
        let slot = &mut chains[chain.index()].0;
        if let Some(chain) = slot {
            chain.messages = chain.messages.saturating_add(1);
        } else {
            *slot = Some(Chain {
                header: keys::copy(header),
                ratchet: *ratchet,
                messages: NonZeroUsize::MIN,
            });
            self.current = Some(chain);
        }
        skipped[self.retained].0 = Some(Skipped {
            message,
            chain,
            number,
        });
        self.retained += 1;
    }
}

impl Default for Storage<'_> {
    fn default() -> Self {
        Self {
            backing: Backing::Borrowed {
                skipped: &mut [],
                chains: &mut [],
            },
            retained: 0,
            current: None,
        }
    }
}

impl Drop for Storage<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Exclusive receive transaction. Append directly into the final storage, then
/// publish by keeping the appended prefix or erase it and restore the old chain.
pub(super) struct Staged<'storage, 'slots> {
    storage: &'storage mut Storage<'slots>,
    retained: usize,
    current: Option<ChainIndex>,
    committed: bool,
}

impl Staged<'_, '_> {
    pub(super) fn extend(
        &mut self,
        header: &Secret,
        ratchet: &[u8; 32],
        numbers: Range<u32>,
        mut derive: impl FnMut() -> Result<Secret, Error>,
    ) -> Result<(), Error> {
        if numbers.is_empty() {
            return Ok(());
        }
        let count = usize::try_from(numbers.end - numbers.start).map_err(|_| Error::Overflow)?;
        let required = self
            .storage
            .retained
            .checked_add(count)
            .ok_or(Error::Overflow)?;
        self.storage.backing.reserve_messages(required)?;
        let chain = self.storage.reserve_chain()?;
        for number in numbers {
            self.storage
                .append(chain, header, ratchet, number, derive()?);
        }
        Ok(())
    }

    /// After a receive ratchet, the former active chain may only fill old gaps.
    pub(super) fn advance(&mut self) {
        self.storage.current = None;
    }

    pub(super) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for Staged<'_, '_> {
    fn drop(&mut self) {
        if !self.committed {
            for index in (self.retained..self.storage.retained).rev() {
                if let Some(key) = &self.storage.messages()[index].0 {
                    self.storage.remove(index, key.chain);
                }
            }
            self.storage.current = self.current;
        }
    }
}
