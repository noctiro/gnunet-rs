//! Bounded route storage with CID and endpoint indexes over stable slots.

use super::{
    RouteRecord, RouteSlot,
    frames::RouteIndex,
    lifecycle::{Hop, RouteState},
    maintenance::Alarm,
};
use core::{
    fmt,
    ops::{Index, IndexMut, Range},
};
use gnunet_types::Error;
mod reclaim;
mod work;
use reclaim::Reclaims;
pub use work::RouteWorkSlot;
use work::{Order, Work};

/// Caller-owned route slots and scratch space for their lookup and work indexes.
pub struct RouteStorage<'slots, const P: usize = 16> {
    slots: &'slots mut [RouteSlot<P>],
    cid_order: &'slots mut [u32],
    endpoint_order: &'slots mut [u32],
    work: &'slots mut [RouteWorkSlot],
}

impl<'slots, const P: usize> RouteStorage<'slots, P> {
    /// Pair empty route slots with equally sized scratch slices.
    /// The book ignores the initial contents of the indexes.
    ///
    /// # Errors
    /// Returns `InvalidInput` for empty or mismatched slices, `Capacity` if the
    /// slot count exceeds `u32::MAX`, or `Conflict` if a slot holds a route.
    pub fn new(
        slots: &'slots mut [RouteSlot<P>],
        cid_order: &'slots mut [u32],
        endpoint_order: &'slots mut [u32],
        work: &'slots mut [RouteWorkSlot],
    ) -> Result<Self, Error> {
        if slots.is_empty()
            || slots.len() != cid_order.len()
            || slots.len() != endpoint_order.len()
            || slots.len() != work.len()
        {
            return Err(Error::InvalidInput);
        }
        u32::try_from(slots.len()).map_err(|_| Error::Capacity)?;
        if slots
            .iter()
            .any(|slot| slot.record.is_some() || !slot.frames.is_empty())
        {
            return Err(Error::Conflict);
        }
        Ok(Self {
            slots,
            cid_order,
            endpoint_order,
            work,
        })
    }
}

impl<const P: usize> fmt::Debug for RouteStorage<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteStorage")
            .field("capacity", &self.slots.len())
            .finish_non_exhaustive()
    }
}

pub(super) struct InsertAt(usize);

pub(super) struct Vacancy {
    index: u32,
    at: InsertAt,
}

impl Vacancy {
    pub(super) const fn slot(&self) -> usize {
        self.index as usize
    }
}

pub(super) struct Routes<'slots, const P: usize> {
    slots: &'slots mut [RouteSlot<P>],
    // Retained rows sorted by full CID, followed by reusable rows in slot order.
    cid_order: &'slots mut [u32],
    occupied: usize,
    // Only endpoint rows, sorted by (full peer identity, original slot).
    endpoint_order: &'slots mut [u32],
    endpoint_count: usize,
    reclaims: Reclaims,
    work: Work<'slots>,
    relay_idle_micros: u64,
    end: usize,
}

impl<'slots, const P: usize> Routes<'slots, P> {
    pub(super) fn new(storage: RouteStorage<'slots, P>, relay_idle_micros: u64) -> Self {
        let RouteStorage {
            slots,
            cid_order,
            endpoint_order,
            work,
        } = storage;
        for (entry, index) in cid_order.iter_mut().zip(0_u32..) {
            *entry = index;
        }
        Self {
            slots,
            cid_order,
            occupied: 0,
            endpoint_order,
            endpoint_count: 0,
            reclaims: Reclaims::default(),
            work: Work::new(work),
            relay_idle_micros,
            end: 0,
        }
    }

    pub(super) const fn available(&self) -> usize {
        self.slots.len() - self.occupied
    }

    pub(super) const fn indices(&self) -> Range<usize> {
        0..self.end
    }

    pub(super) fn retained(&self) -> &[RouteSlot<P>] {
        &self.slots[..self.end]
    }

    pub(super) fn get(&self, index: usize) -> Option<&RouteSlot<P>> {
        self.retained().get(index)
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut RouteSlot<P>> {
        self.slots[..self.end].get_mut(index)
    }

    fn position(&self, cid: &[u8; 32]) -> Result<usize, usize> {
        self.cid_order[..self.occupied].binary_search_by(|&index| {
            self.slots[index as usize]
                .record
                .as_ref()
                .map(|record| &record.connection)
                .cmp(&Some(cid))
        })
    }

    pub(super) fn search(&self, cid: &[u8; 32]) -> Result<usize, InsertAt> {
        self.position(cid)
            .map(|at| self.cid_order[at] as usize)
            .map_err(InsertAt)
    }

    pub(super) fn vacancy(&self, at: InsertAt) -> Option<Vacancy> {
        let index = *self.cid_order.get(self.occupied)?;
        Some(Vacancy { index, at })
    }

    fn endpoint(&self, index: u32) -> Option<&[u8; 32]> {
        self.slots[index as usize].record.as_ref()?.endpoint_peer()
    }

    fn endpoint_start(&self, peer: &[u8; 32]) -> usize {
        self.endpoint_order[..self.endpoint_count]
            .partition_point(|&index| self.endpoint(index) < Some(peer))
    }

    pub(super) fn endpoints(&self, peer: [u8; 32]) -> impl Iterator<Item = (usize, &RouteSlot<P>)> {
        let start = self.endpoint_start(&peer);
        self.endpoint_order[start..self.endpoint_count]
            .iter()
            .map_while(move |&index| {
                let index = index as usize;
                let slot = &self.slots[index];
                (slot.record.as_ref()?.endpoint_peer()? == &peer).then_some((index, slot))
            })
    }

    // Ranks stay valid across retirement. Only insertion and explicit release
    // change these memberships.
    pub(super) fn endpoint_ranks(&self, peer: &[u8; 32]) -> Range<usize> {
        let start = self.endpoint_start(peer);
        let length = self.endpoint_order[start..self.endpoint_count]
            .partition_point(|&index| self.endpoint(index) == Some(peer));
        start..start + length
    }

    pub(super) fn endpoint_slot(&self, rank: usize) -> usize {
        self.endpoint_order[rank] as usize
    }

    pub(super) fn releasable(&self) -> Option<(usize, &RouteRecord<P>)> {
        let slot = self.reclaims.first()?.slot();
        Some((slot, self.slots[slot].record.as_ref()?))
    }

    pub(super) fn mark_releasable(&mut self, index: RouteIndex) -> Result<(), Error> {
        let slot = self.get(index.slot()).ok_or(Error::StaleGeneration)?;
        if slot.frames.is_empty()
            && let Some(record) = slot.record.as_ref()
            && matches!(record.state, RouteState::Retiring(notices) if notices.is_empty())
        {
            self.reclaims.append(self.slots, index)?;
        }
        Ok(())
    }

    pub(super) fn notice_done(&mut self, index: RouteIndex, hop: Hop) -> Result<(), Error> {
        let record = self
            .get_mut(index.slot())
            .and_then(|slot| slot.record.as_mut())
            .ok_or(Error::StaleGeneration)?;
        let RouteState::Retiring(notices) = &mut record.state else {
            return Err(Error::StaleGeneration);
        };
        notices.clear(hop);
        self.mark_releasable(index)?;
        self.refresh_work(index.slot());
        Ok(())
    }

    pub(super) fn refresh_work(&mut self, slot: usize) {
        let rows = &self.slots;
        let idle = self.relay_idle_micros;
        self.work.update(Order::Alarm, slot, |row| {
            rows[row].alarm(idle).map(|alarm| alarm.at)
        });
        self.work
            .update(Order::Output, slot, |row| rows[row].output_bytes());
    }

    pub(super) fn next_alarm(&self) -> Option<(usize, Alarm)> {
        let row = self.work.first(Order::Alarm)?;
        self.slots[row]
            .alarm(self.relay_idle_micros)
            .map(|alarm| (row, alarm))
    }

    pub(super) fn next_output(&self) -> Option<(usize, usize)> {
        let row = self.work.first(Order::Output)?;
        self.slots[row].output_bytes().map(|bytes| (row, bytes))
    }

    pub(super) fn insert(&mut self, vacancy: Vacancy, record: RouteRecord<P>) {
        let index = vacancy.slot();
        if let Some(peer) = record.endpoint_peer() {
            let at = self.endpoint_order[..self.endpoint_count]
                .partition_point(|&row| (self.endpoint(row), row) < (Some(peer), vacancy.index));
            self.endpoint_order
                .copy_within(at..self.endpoint_count, at + 1);
            self.endpoint_order[at] = vacancy.index;
            self.endpoint_count += 1;
        }
        let slot = &mut self.slots[index];
        debug_assert!(slot.record.is_none() && slot.frames.is_empty());
        let at = vacancy.at.0;
        self.cid_order.copy_within(at..self.occupied, at + 1);
        self.cid_order[at] = vacancy.index;
        slot.record = Some(record);
        self.occupied += 1;
        self.end = self.end.max(index + 1);
    }

    pub(super) fn remove(&mut self, index: usize) -> Result<(), Error> {
        let slot = self.get(index).ok_or(Error::StaleGeneration)?;
        let record = slot.record.as_ref().ok_or(Error::StaleGeneration)?;
        let at = self
            .position(&record.connection)
            .map_err(|_| Error::StaleGeneration)?;
        let row = self.cid_order[at];
        if row as usize != index {
            return Err(Error::StaleGeneration);
        }
        debug_assert!(slot.frames.is_empty());
        let peer_at = record
            .endpoint_peer()
            .map(|peer| {
                self.endpoint_order[..self.endpoint_count]
                    .binary_search_by(|&other| {
                        (self.endpoint(other), other).cmp(&(Some(peer), row))
                    })
                    .map_err(|_| Error::StaleGeneration)
            })
            .transpose()?;
        self.reclaims.remove(self.slots, RouteIndex::new(index))?;
        if let Some(peer_at) = peer_at {
            self.endpoint_order
                .copy_within(peer_at + 1..self.endpoint_count, peer_at);
            self.endpoint_count -= 1;
        }
        let after_recycled =
            self.occupied + self.cid_order[self.occupied..].partition_point(|&free| free < row);
        // Shift both tails in one move, then restore the row to the free suffix.
        self.cid_order.copy_within(at + 1..after_recycled, at);
        self.cid_order[after_recycled - 1] = row;
        self.occupied -= 1;
        self.slots[index].record = None;
        if self.occupied == 0 {
            self.end = 0;
        } else if index + 1 == self.end {
            self.end = self.slots[..index]
                .iter()
                .rposition(|slot| slot.record.is_some())
                .map_or(0, |last| last + 1);
        }
        Ok(())
    }
}

impl<const P: usize> Index<usize> for Routes<'_, P> {
    type Output = RouteSlot<P>;

    fn index(&self, index: usize) -> &Self::Output {
        &self.slots[index]
    }
}

impl<const P: usize> IndexMut<usize> for Routes<'_, P> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.slots[index]
    }
}
