//! Host backing with hop-sized paths and a destination-ordered slot index.
use super::{Lease, MAX_ROUTE_PEERS, Path, PeerId, Retired, Row, Stored, retire_rows};
use alloc::vec::Vec;
use core::{mem::size_of, ops::ControlFlow};
use gnunet_types::Error;

pub(super) struct Entry {
    lease: Lease,
    path: Vec<PeerId>,
}

impl Entry {
    fn target(&self) -> &PeerId {
        &self.path[self.path.len() - 1]
    }

    fn path_bytes(&self) -> usize {
        self.path.capacity() * size_of::<PeerId>()
    }
}

impl Row for Option<Entry> {
    fn stored(&self) -> Option<Stored<'_>> {
        let entry = self.as_ref()?;
        Some(Stored {
            lease: &entry.lease,
            path: &entry.path,
        })
    }

    fn clear(&mut self) {
        *self = None;
    }
}

fn target_at(rows: &[Option<Entry>], index: usize) -> Option<&PeerId> {
    rows[index].as_ref().map(Entry::target)
}

#[derive(Clone, Copy)]
pub(in crate::dv::routes) struct IndexedRows<'a> {
    pub(super) rows: &'a [Option<Entry>],
    by_target: &'a [usize],
}

impl<'a> IndexedRows<'a> {
    pub(in crate::dv::routes) fn groups(
        self,
    ) -> impl Iterator<Item = impl Iterator<Item = (usize, Stored<'a>)>> {
        self.by_target
            .chunk_by(move |&a, &b| target_at(self.rows, a) == target_at(self.rows, b))
            .map(move |group| {
                group
                    .iter()
                    .filter_map(move |&index| Some((index, self.rows[index].stored()?)))
            })
    }

    pub(super) fn scan_target<T>(
        self,
        target: &PeerId,
        mut visit: impl FnMut(usize, Stored<'a>) -> ControlFlow<T>,
    ) -> ControlFlow<T> {
        let start = self
            .by_target
            .partition_point(|&index| target_at(self.rows, index) < Some(target));
        for &index in &self.by_target[start..] {
            let Some(stored) = self.rows[index]
                .stored()
                .filter(|row| row.target() == target)
            else {
                break;
            };
            visit(index, stored)?;
        }
        ControlFlow::Continue(())
    }
}

/// Capacity of a compact route backing, excluding its inline header and
/// allocator bookkeeping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactMemory {
    /// Bytes for stable route slots and their destination index.
    pub slot_bytes: usize,
    /// Allocated capacity of live paths; zero for empty slots.
    pub path_bytes: usize,
    /// Upper bound for all paths and one in-progress replacement.
    pub path_budget_bytes: usize,
}

/// Fallibly allocated route slots with separately owned, hop-sized paths.
/// Slots stay at their original indices when paths are installed or retired.
pub struct CompactStorage {
    rows: Vec<Option<Entry>>,
    // Live indices sorted by (final peer, slot index); ties keep slot order.
    by_target: Vec<usize>,
    path_budget_bytes: usize,
}

impl CompactStorage {
    /// Check the requested slots and the upper bound for their paths before
    /// allocating anything. This reports zero allocated path bytes.
    pub fn planned_memory(slots: usize) -> Result<CompactMemory, Error> {
        if slots == 0 {
            return Err(Error::Capacity);
        }
        let slot_bytes = slots
            .checked_mul(size_of::<Option<Entry>>() + size_of::<usize>())
            .ok_or(Error::Overflow)?;
        // The old path must remain valid until the new allocation is ready.
        let path_budget_bytes = slots
            .checked_add(1)
            .and_then(|slots| slots.checked_mul(MAX_ROUTE_PEERS * size_of::<PeerId>()))
            .ok_or(Error::Overflow)?;
        Ok(CompactMemory {
            slot_bytes,
            path_bytes: 0,
            path_budget_bytes,
        })
    }

    /// Allocate the empty slot directory and reserve its destination index.
    /// Path buffers are created only on admission and released on retirement.
    pub fn new(slots: usize) -> Result<Self, Error> {
        let plan = Self::planned_memory(slots)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(slots).map_err(|_| Error::Capacity)?;
        let mut by_target = Vec::new();
        by_target
            .try_reserve_exact(slots)
            .map_err(|_| Error::Capacity)?;
        rows.resize_with(slots, || None);
        Ok(Self {
            rows,
            by_target,
            path_budget_bytes: plan.path_budget_bytes,
        })
    }

    /// Current Rust-reported allocated capacity and future path allowance.
    pub fn memory(&self) -> CompactMemory {
        CompactMemory {
            slot_bytes: self.rows.capacity() * size_of::<Option<Entry>>()
                + self.by_target.capacity() * size_of::<usize>(),
            path_bytes: self.rows.iter().flatten().map(Entry::path_bytes).sum(),
            path_budget_bytes: self.path_budget_bytes,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn view(&self, used: usize) -> IndexedRows<'_> {
        IndexedRows {
            rows: &self.rows[..used],
            by_target: &self.by_target,
        }
    }

    pub(super) fn lease_mut(&mut self, index: usize) -> Option<&mut Lease> {
        Some(&mut self.rows.get_mut(index)?.as_mut()?.lease)
    }

    pub(super) fn retire(
        &mut self,
        used: usize,
        remove: impl FnMut(Stored<'_>) -> bool,
    ) -> Retired {
        let retired = retire_rows(&mut self.rows[..used], remove);
        if retired.removed != 0 {
            self.by_target.retain(|&index| self.rows[index].is_some());
        }
        retired
    }

    pub(super) fn replace(
        &mut self,
        index: usize,
        path: Path<'_>,
        lease: impl FnOnce() -> Result<Lease, Error>,
    ) -> Result<(), Error> {
        let target = path.target();
        let position = match self.rows.get(index).ok_or(Error::Capacity)? {
            Some(entry) => {
                if entry.target() != target {
                    return Err(Error::Conflict);
                }
                None
            }
            None => Some(self.by_target.partition_point(|&existing| {
                (target_at(&self.rows, existing), existing) < (Some(target), index)
            })),
        };
        let path = path.peers;
        let row = &mut self.rows[index];
        if let Some(entry) = row.as_mut().filter(|entry| entry.path.len() == path.len()) {
            let lease = lease()?;
            entry.path.copy_from_slice(path);
            entry.lease = lease;
            return Ok(());
        }

        let mut peers = Vec::new();
        peers
            .try_reserve_exact(path.len())
            .map_err(|_| Error::Capacity)?;
        // Count actual capacity when enforcing the per-slot bound.
        if peers.capacity() > MAX_ROUTE_PEERS {
            return Err(Error::Capacity);
        }
        peers.extend_from_slice(path);
        let entry = Entry {
            lease: lease()?,
            path: peers,
        };
        *row = Some(entry);
        // The empty slot implies space in the index reserved at construction.
        if let Some(position) = position {
            self.by_target.insert(position, index);
        }
        Ok(())
    }
}
