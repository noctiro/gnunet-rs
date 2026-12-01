//! First-write epoch hint index with owned and caller-owned storage.

use crate::{Error, Hash, storage::Backing};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{
    fmt,
    mem::{self, size_of},
    num::NonZeroUsize,
};
use gnunet_types::Error as Fault;

// A message can introduce three distinct hints. Leave one bucket of headroom.
const BUCKETS_PER_MESSAGE: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct EpochAlias {
    pub key: Hash,
    pub epoch: Hash,
}

impl EpochAlias {
    const EMPTY: Self = Self {
        key: [0; 64],
        epoch: [0; 64],
    };
}

/// One bucket in the caller-owned room epoch hint index.
pub struct EpochAliasCell {
    // The occupied prefix is stable across lookup table widths. Checkpoints
    // visit this prefix so placement and rehashing never change their order.
    entry: EpochAlias,
    bucket: Option<NonZeroUsize>,
}

impl EpochAliasCell {
    /// A vacant bucket ready for caller-owned room storage.
    pub const fn empty() -> Self {
        Self {
            entry: EpochAlias::EMPTY,
            bucket: None,
        }
    }
}

impl fmt::Debug for EpochAliasCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EpochAliasCell([REDACTED])")
    }
}

pub(crate) struct AliasBuckets<'id> {
    cells: Backing<EpochAliasCell, &'id mut [EpochAliasCell]>,
    count: usize,
    pending: usize,
    #[cfg(feature = "alloc")]
    limit: usize,
}

enum Position {
    Found { bucket: usize, entry: NonZeroUsize },
    Vacant(usize),
    Full,
}

fn home(key: &Hash, width: usize) -> usize {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&key[..8]);
    // The prefix selects a starting bucket. Lookups compare all 64 key bytes.
    (u64::from_le_bytes(bytes) as usize) % width
}

fn position(cells: &[EpochAliasCell], key: &Hash) -> Position {
    if cells.is_empty() {
        return Position::Full;
    }
    let at = home(key, cells.len());
    for bucket in (at..cells.len()).chain(0..at) {
        match cells[bucket].bucket {
            Some(entry) if cells[entry.get() - 1].entry.key == *key => {
                return Position::Found { bucket, entry };
            }
            Some(_) => {}
            None => return Position::Vacant(bucket),
        }
    }
    Position::Full
}

fn store(cells: &mut [EpochAliasCell], bucket: usize, index: usize, entry: EpochAlias) {
    cells[index].entry = entry;
    cells[bucket].bucket = Some(NonZeroUsize::MIN.saturating_add(index));
}

#[cfg(feature = "alloc")]
struct Growth {
    cells: Vec<EpochAliasCell>,
    bytes: usize,
}

/// Capacity held by admitted originals until the scheduler writes their hints.
#[must_use]
pub(crate) struct AliasReservation<'room, 'id> {
    table: &'room mut AliasBuckets<'id>,
    pending: usize,
    #[cfg(feature = "alloc")]
    growth: Option<Growth>,
}

impl AliasReservation<'_, '_> {
    pub(crate) fn commit(self) -> usize {
        self.table.pending = self.pending;
        #[cfg(feature = "alloc")]
        if let Some(growth) = self.growth {
            self.table.cells = Backing::Owned(growth.cells);
            return growth.bytes;
        }
        0
    }

    pub(crate) fn bytes(&self) -> usize {
        #[cfg(feature = "alloc")]
        if let Some(growth) = &self.growth {
            return growth.bytes;
        }
        0
    }
}

/// A first write prepared for the exact key. Any replacement backing stays
/// private until the enclosing operation is ready to publish.
pub(crate) struct AliasInsertion<'room, 'id> {
    table: &'room mut AliasBuckets<'id>,
    entry: EpochAlias,
    index: usize,
    #[cfg(feature = "alloc")]
    growth: Option<Growth>,
}

impl AliasInsertion<'_, '_> {
    pub(crate) fn bytes(&self) -> usize {
        #[cfg(feature = "alloc")]
        let bytes = self.growth.as_ref().map_or(0, |growth| growth.bytes);
        #[cfg(not(feature = "alloc"))]
        let bytes = 0;
        bytes
    }

    pub(crate) fn insert(self) {
        #[cfg(feature = "alloc")]
        if let Some(growth) = self.growth {
            self.table.cells = Backing::Owned(growth.cells);
        }
        self.table.insert_at(self.index, self.entry);
    }
}

impl<'id> AliasBuckets<'id> {
    #[cfg(feature = "alloc")]
    pub fn owned(messages: usize) -> Result<Self, Error> {
        Ok(Self {
            cells: Backing::Owned(Vec::new()),
            count: 0,
            pending: 0,
            limit: Self::bucket_count(messages)?,
        })
    }

    pub fn fixed(cells: &'id mut [EpochAliasCell]) -> Self {
        cells.fill_with(EpochAliasCell::empty);
        Self {
            #[cfg(feature = "alloc")]
            limit: cells.len(),
            cells: Backing::fixed(cells),
            count: 0,
            pending: 0,
        }
    }

    pub fn into_fixed(mut self) -> Option<&'id mut [EpochAliasCell]> {
        let cells = mem::take(self.cells.fixed_mut()?);
        cells.fill_with(EpochAliasCell::empty);
        Some(cells)
    }

    pub fn bucket_count(messages: usize) -> Result<usize, Error> {
        messages
            .checked_mul(BUCKETS_PER_MESSAGE)
            .ok_or_else(|| Fault::Overflow.into())
    }

    pub fn required_bytes(count: usize) -> Result<usize, Error> {
        count
            .checked_mul(size_of::<EpochAliasCell>())
            .ok_or_else(|| Fault::Overflow.into())
    }

    pub fn bytes(&self) -> Result<usize, Error> {
        Self::required_bytes(self.cells.capacity())
    }

    /// Reserve space for distinct new hints, returning the additional charge.
    pub fn reserve(&mut self, needed: usize, budget: usize) -> Result<usize, Error> {
        Ok(self.prepare_registration(0, needed, budget)?.commit())
    }

    /// Plan a frame's claim together with its other retained storage.
    pub(crate) fn prepare_claim(
        &mut self,
        claim: usize,
        budget: usize,
    ) -> Result<AliasReservation<'_, 'id>, Error> {
        let pending = self.pending.checked_add(claim).ok_or(Fault::Overflow)?;
        self.prepare_space(pending, 0, budget)
    }

    /// Redeem the claim for an authenticated original. A deferred signer has
    /// no claim and must provision only its actual new hints at this boundary.
    pub(crate) fn prepare_registration(
        &mut self,
        claim: usize,
        new_hints: usize,
        budget: usize,
    ) -> Result<AliasReservation<'_, 'id>, Error> {
        let pending = self.pending.checked_sub(claim).ok_or(Fault::Conflict)?;
        self.prepare_space(pending, new_hints, budget)
    }

    fn prepare_space(
        &mut self,
        pending: usize,
        new_hints: usize,
        budget: usize,
    ) -> Result<AliasReservation<'_, 'id>, Error> {
        let needed = pending.checked_add(new_hints).ok_or(Fault::Overflow)?;
        #[cfg(feature = "alloc")]
        if needed != 0
            && let Some(growth) = self.growth(needed, budget)?
        {
            return Ok(AliasReservation {
                table: self,
                pending,
                growth: Some(growth),
            });
        }
        #[cfg(not(feature = "alloc"))]
        let _ = budget;
        if needed > self.cells.as_ref().len().saturating_sub(self.count) {
            return Err(Fault::Capacity.into());
        }
        Ok(AliasReservation {
            table: self,
            pending,
            #[cfg(feature = "alloc")]
            growth: None,
        })
    }

    #[cfg(feature = "alloc")]
    fn growth(&self, needed: usize, budget: usize) -> Result<Option<Growth>, Error> {
        let required = self.count.checked_add(needed).ok_or(Fault::Overflow)?;
        let Backing::Owned(old) = &self.cells else {
            return Ok(None);
        };
        let preferred = required
            .saturating_add(required.div_ceil(3))
            .min(self.limit);
        if required > self.limit {
            return Err(Fault::Capacity.into());
        }
        if preferred <= old.len() {
            return Ok(None);
        }
        let affordable = old
            .capacity()
            .saturating_add(budget / size_of::<EpochAliasCell>());
        if required <= old.len() && affordable < preferred {
            // Filling an already provisioned bucket is possible under pressure.
            return Ok(None);
        }
        let width = old
            .len()
            .saturating_mul(2)
            .max(BUCKETS_PER_MESSAGE)
            .max(preferred)
            .min(self.limit)
            .min(affordable);
        if width < required {
            return Err(Fault::Capacity.into());
        }
        let mut cells = Vec::new();
        if cells.try_reserve_exact(width).is_err() {
            return if required <= old.len() {
                Ok(None)
            } else {
                Err(Fault::Capacity.into())
            };
        }
        let added = cells
            .capacity()
            .checked_sub(old.capacity())
            .ok_or(Fault::Conflict)?;
        let bytes = Self::required_bytes(added)?;
        if bytes > budget {
            return if required <= old.len() {
                Ok(None)
            } else {
                Err(Fault::Capacity.into())
            };
        }
        cells.resize_with(width, EpochAliasCell::empty);
        for (index, entry) in self.iter().enumerate() {
            let Position::Vacant(bucket) = position(&cells, &entry.key) else {
                return Err(Fault::Conflict.into());
            };
            store(&mut cells, bucket, index, *entry);
        }
        Ok(Some(Growth { cells, bytes }))
    }

    /// Prepare one exact insertion so a frame and its routing effects can
    /// commit together even when the alias index needs to move.
    pub(crate) fn prepare_insert(
        &mut self,
        key: Hash,
        epoch: Hash,
        budget: usize,
    ) -> Result<Option<AliasInsertion<'_, 'id>>, Error> {
        let at = position(self.cells.as_ref(), &key);
        if key == [0; 64] || matches!(at, Position::Found { .. }) {
            return Ok(None);
        }
        let needed = self.pending.checked_add(1).ok_or(Fault::Overflow)?;
        #[cfg(feature = "alloc")]
        let growth = self.growth(needed, budget)?;
        #[cfg(feature = "alloc")]
        let (at, width) = growth
            .as_ref()
            .map_or((at, self.cells.as_ref().len()), |grown| {
                (position(&grown.cells, &key), grown.cells.len())
            });
        #[cfg(not(feature = "alloc"))]
        let width = {
            let _ = budget;
            self.cells.as_ref().len()
        };
        if needed > width.saturating_sub(self.count) {
            return Err(Fault::Capacity.into());
        }
        let Position::Vacant(index) = at else {
            return Err(Fault::Capacity.into());
        };
        Ok(Some(AliasInsertion {
            table: self,
            entry: EpochAlias { key, epoch },
            index,
            #[cfg(feature = "alloc")]
            growth,
        }))
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn iter(&self) -> impl Iterator<Item = &EpochAlias> {
        self.cells.as_ref()[..self.count]
            .iter()
            .map(|cell| &cell.entry)
    }

    pub(crate) fn get(&self, key: &Hash) -> Option<Hash> {
        let cells = self.cells.as_ref();
        let Position::Found { entry, .. } = position(cells, key) else {
            return None;
        };
        Some(cells[entry.get() - 1].entry.epoch)
    }

    pub(crate) fn insert(&mut self, key: Hash, epoch: Hash) -> Result<(), Error> {
        if key == [0; 64] {
            return Ok(());
        }
        match position(self.cells.as_ref(), &key) {
            Position::Vacant(index) => self.insert_at(index, EpochAlias { key, epoch }),
            Position::Found { .. } => {}
            Position::Full => return Err(Fault::Capacity.into()),
        }
        Ok(())
    }

    fn insert_at(&mut self, bucket: usize, entry: EpochAlias) {
        store(self.cells.as_mut(), bucket, self.count, entry);
        self.count += 1;
    }

    /// Repair the original linear-probe cluster after removing a first write.
    pub(crate) fn remove(&mut self, key: &Hash) -> Result<bool, Error> {
        let cells = self.cells.as_mut();
        let Position::Found {
            bucket: mut hole,
            entry,
        } = position(cells, key)
        else {
            return Ok(false);
        };
        let width = cells.len();
        let count = self.count.checked_sub(1).ok_or(Fault::Conflict)?;
        // A formerly full table can wrap once after the moving hole. A second
        // pass reaches that hole; already shifted entries cannot move again.
        let work = width.checked_mul(2).ok_or(Fault::Overflow)?;
        // Move the last entry into the gap. Its index is independent of the
        // hash table width, so every backing encodes the same sequence.
        let index = entry.get() - 1;
        if index != count {
            let last = cells[count].entry;
            let Position::Found { bucket, .. } = position(cells, &last.key) else {
                return Err(Fault::Conflict.into());
            };
            store(cells, bucket, index, last);
        }
        cells[count].entry = EpochAlias::EMPTY;
        cells[hole].bucket = None;
        self.count = count;
        let mut scan = (hole + 1) % width;
        let distance = |from: usize, to: usize| {
            if to >= from {
                to - from
            } else {
                width - (from - to)
            }
        };
        for _ in 0..work {
            let Some(entry) = cells[scan].bucket else {
                break;
            };
            let start = home(&cells[entry.get() - 1].entry.key, width);
            if distance(start, hole) < distance(start, scan) {
                cells[hole].bucket = cells[scan].bucket.take();
                hole = scan;
            }
            scan = (scan + 1) % width;
        }
        Ok(true)
    }
}

impl Drop for AliasBuckets<'_> {
    fn drop(&mut self) {
        if let Some(cells) = self.cells.fixed_mut() {
            cells.fill_with(EpochAliasCell::empty);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "alloc")]
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert exact first-write values after growth"
    )]
    fn growth_preserves_first_writes_and_an_uncommitted_insert_is_invisible() -> Result<(), Error> {
        let mut owned = AliasBuckets::owned(8)?;
        let one_bucket = AliasBuckets::required_bytes(1)?;
        assert_eq!(
            owned.reserve(1, one_bucket - 1),
            Err(Fault::Capacity.into())
        );
        assert_eq!(owned.bytes()?, 0);
        owned.reserve(4, AliasBuckets::required_bytes(4)?)?;
        let old_bytes = owned.bytes()?;
        for byte in 1..=4 {
            owned.insert([byte; 64], [byte + 16; 64])?;
        }
        let new = [5; 64];
        let first = [1; 64];
        let epoch = [17; 64];
        let pending = owned
            .prepare_insert(new, epoch, usize::MAX)?
            .ok_or(Fault::Conflict)?;
        assert!(pending.bytes() > 0);
        drop(pending);
        assert_eq!(owned.get(&new), None);
        assert_eq!(owned.bytes()?, old_bytes);

        owned
            .prepare_insert(new, epoch, usize::MAX)?
            .ok_or(Fault::Conflict)?
            .insert();
        assert_eq!(owned.get(&new), Some(epoch));
        assert!(owned.prepare_insert(first, [0; 64], 0)?.is_none());
        assert_eq!(owned.get(&first), Some(epoch));
        assert_eq!(owned.len(), 5);
        Ok(())
    }

    #[test]
    #[expect(clippy::panic_in_result_fn, reason = "Check partition reuse")]
    fn fixed_storage_is_reclaimed() -> Result<(), Error> {
        let mut cells = [const { EpochAliasCell::empty() }; 4];
        let mut fixed = AliasBuckets::fixed(&mut cells);
        assert_eq!(fixed.reserve(4, 0)?, 0);
        assert_eq!(fixed.reserve(5, usize::MAX), Err(Fault::Capacity.into()));
        fixed.insert([1; 64], [2; 64])?;
        assert_eq!(fixed.len(), 1);
        assert_eq!(fixed.iter().count(), 1);
        let reclaimed = fixed.into_fixed().ok_or(Fault::Conflict)?;
        assert!(
            reclaimed
                .iter()
                .all(|cell| cell.bucket.is_none() && cell.entry.key == [0; 64])
        );
        Ok(())
    }
}
