//! Original liveness clocks and ordered retirement work for stable slots.

use super::{Activity, Budget, Communicator, Failure, Slot, Slots};
use gnunet_resources::{
    PackedSlotSet, reclaim_sparse, try_reserve_bounded, validate_array_capacity,
};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::{
    num::{NonZeroU32, NonZeroU64},
    ops::Range,
};

const PAGE_SLOTS: usize = u32::BITS as usize;

// Each page keeps one heap entry and the minimum of its armed slots. Touching
// the minimum or expiring the page visits at most one word of original rows.
#[derive(Default)]
struct Page {
    at: u64,
    armed: u32,
    first: Option<NonZeroU32>,
    cell: Cell,
}

impl Page {
    fn key(&self) -> Option<u64> {
        self.first.map(|_| self.at)
    }

    fn insert(&mut self, bit: u32, at: u64) {
        if self.first.is_none() || at < self.at {
            self.first = NonZeroU32::new(bit);
            self.at = at;
        }
        self.armed |= bit;
    }

    fn rebuild(&mut self, index: usize, mut keep: impl FnMut(Slot) -> Option<u64>) {
        let mut candidates = std::mem::take(&mut self.armed);
        self.first = None;
        while candidates != 0 {
            let bit = candidates.trailing_zeros();
            candidates &= candidates - 1;
            if let Some(at) =
                Slot::from_offset(index * PAGE_SLOTS + bit as usize).and_then(&mut keep)
            {
                self.insert(1 << bit, at);
            }
        }
    }
}

pub(super) trait LastActivity {
    fn last_activity(&self) -> u64;
}

pub(super) struct Deadlines {
    lifetime: Option<NonZeroU64>,
    page_limit: usize,
    pages: Vec<Page>,
    timers: Heap,
    due: PackedSlotSet,
}

impl Deadlines {
    pub(super) fn new(limit: usize, lifetime: NonZeroU64) -> Result<Self, Error> {
        let page_limit = limit.div_ceil(PAGE_SLOTS);
        validate_array_capacity::<Page>(page_limit)?;
        Ok(Self {
            lifetime: Some(lifetime),
            page_limit,
            pages: Vec::new(),
            timers: Heap::default(),
            due: PackedSlotSet::new(limit)?,
        })
    }

    pub(super) fn reserve(&mut self, slot: Slot) -> Result<(), Error> {
        if self.lifetime.is_none() {
            return Err(Error::Closed);
        }
        let needed = slot.after().div_ceil(PAGE_SLOTS);
        let additional = needed.saturating_sub(self.pages.len());
        try_reserve_bounded(&mut self.pages, self.page_limit, additional)?;
        self.due.reserve(slot)?;
        if additional != 0 {
            self.pages.resize_with(needed, Page::default);
        }
        Ok(())
    }

    pub(super) fn reached(&self, row: &impl LastActivity, now: u64) -> bool {
        self.lifetime
            .is_none_or(|lifetime| now.saturating_sub(row.last_activity()) >= lifetime.get())
    }

    fn target(lifetime: NonZeroU64, row: &impl LastActivity) -> Option<u64> {
        row.last_activity().checked_add(lifetime.get())
    }

    fn earliest(&self) -> Option<(usize, u64)> {
        let index = self.timers.first(&self.pages, |page| &page.cell)?;
        Some((index, self.pages[index].at))
    }

    pub(super) fn next_wakeup(&self) -> Option<u64> {
        self.earliest()
            .map(|(_, at)| at)
            .filter(|&at| at != u64::MAX)
    }

    fn location(slot: Slot) -> (usize, u32) {
        (
            slot.offset() / PAGE_SLOTS,
            1 << (slot.offset() % PAGE_SLOTS),
        )
    }

    fn edit(&mut self, index: usize, change: impl FnOnce(&mut Page, &mut PackedSlotSet)) {
        let page = &mut self.pages[index];
        let previous = page.key();
        change(page, &mut self.due);
        if previous != page.key() {
            self.timers.update(
                &mut self.pages,
                index,
                |page| &mut page.cell,
                |page, _| page.key(),
            );
        }
    }

    pub(super) fn arm<T: LastActivity>(&mut self, rows: &Slots<T>, slot: Slot, now: u64) {
        let Some(lifetime) = self.lifetime else {
            return;
        };
        let Some(at) = rows.get(slot).and_then(|row| Self::target(lifetime, row)) else {
            self.disarm(rows, slot);
            return;
        };
        if at <= now {
            self.mark_due(rows, slot);
            return;
        }
        self.due.remove(slot);
        let (index, bit) = Self::location(slot);
        self.edit(index, |page, _| {
            if page.first.is_some_and(|first| first.get() == bit) && at > page.at {
                page.rebuild(index, |other| Self::target(lifetime, rows.get(other)?));
            } else {
                page.insert(bit, at);
            }
        });
    }

    pub(super) fn disarm<T: LastActivity>(&mut self, rows: &Slots<T>, slot: Slot) {
        let Some(lifetime) = self.lifetime else {
            return;
        };
        self.due.remove(slot);
        self.remove_future(rows, slot, lifetime);
    }

    pub(super) fn mark_due<T: LastActivity>(&mut self, rows: &Slots<T>, slot: Slot) {
        let Some(lifetime) = self.lifetime else {
            return;
        };
        self.remove_future(rows, slot, lifetime);
        self.due.insert_reserved(slot);
    }

    fn remove_future<T: LastActivity>(
        &mut self,
        rows: &Slots<T>,
        slot: Slot,
        lifetime: NonZeroU64,
    ) {
        let (index, bit) = Self::location(slot);
        if self.pages[index].armed & bit == 0 {
            return;
        }
        self.edit(index, |page, _| {
            page.armed &= !bit;
            if page.first.is_some_and(|first| first.get() == bit) {
                page.rebuild(index, |other| Self::target(lifetime, rows.get(other)?));
            }
        });
    }

    pub(super) fn advance<T: LastActivity>(&mut self, rows: &Slots<T>, now: u64) {
        let Some(lifetime) = self.lifetime else {
            return;
        };
        while let Some((index, _)) = self.earliest().filter(|&(_, at)| at <= now) {
            self.edit(index, |page, due| {
                page.rebuild(index, |slot| {
                    let at = Self::target(lifetime, rows.get(slot)?)?;
                    if at <= now {
                        due.insert_reserved(slot);
                        None
                    } else {
                        Some(at)
                    }
                });
            });
        }
    }

    pub(super) fn due_from(&self, offset: usize) -> Option<Slot> {
        self.due.first_from(offset)
    }

    /// Drop the whole timer index when only terminal retirement can run.
    pub(super) fn stop(&mut self) {
        self.lifetime = None;
        self.clear();
    }

    pub(super) fn reclaim(&mut self, extent: usize) {
        if self.lifetime.is_none() {
            return;
        }
        if extent == 0 {
            self.clear();
        } else {
            self.pages.truncate(extent.div_ceil(PAGE_SLOTS));
            reclaim_sparse(&mut self.pages);
            self.due.reclaim(extent);
        }
    }

    pub(super) fn clear(&mut self) {
        self.timers = Heap::default();
        self.pages = Vec::new();
        self.due.clear();
    }
}

impl Communicator<'_> {
    pub(super) fn advance_liveness(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_clock {
            return Err(Error::TimeUncertain);
        }
        if now != self.last_clock {
            self.last_clock = now;
            if let Some(state) = &mut self.discovery {
                state
                    .validations
                    .expire(now, |lease| self.endpoints.retire_lease(lease));
            }
            self.endpoints.advance_liveness(now);
            self.peers.advance_liveness(now);
        }
        Ok(())
    }

    pub(super) fn maintenance(&mut self) -> Result<Option<Activity>, Failure> {
        if self.endpoints.is_empty() {
            return self.expire_peer();
        }
        // Unsuccessful attempts only change readiness, so this room is valid
        // until a retirement actually enqueues an effect.
        let room = (self.closing || self.endpoints.has_blocked_withdrawals())
            .then(|| self.effect_room(None).unwrap_or_default());
        for mut range in [
            self.maintenance_cursor..usize::MAX,
            0..self.maintenance_cursor,
        ] {
            while let Some(slot) = self.maintenance_from(range.clone(), room) {
                range.start = slot.after();
                if let Some(activity) = self.retire_endpoint(slot, room)? {
                    self.maintenance_cursor = range.start;
                    return Ok(Some(activity));
                }
            }
        }
        self.expire_peer()
    }

    fn maintenance_from(&self, range: Range<usize>, room: Option<Budget>) -> Option<Slot> {
        if self.closing {
            return self.endpoints.closing_from(range, room.unwrap_or_default());
        }
        let slot = if let Some(room) = room {
            self.endpoints.withdrawable_from(range.start, Some(room))
        } else {
            self.endpoints.ready_from(range.start)
        };
        slot.filter(|slot| slot.offset() < range.end)
    }

    pub(super) fn expire_peer(&mut self) -> Result<Option<Activity>, Failure> {
        let expired = if self.closing {
            self.peers.unrouted()
        } else {
            self.peers.expired()
        };
        if let Some(slot) = expired {
            self.peers.retire(slot)?;
            return Ok(Some(Activity::Retired));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stamp(u64);

    impl LastActivity for Stamp {
        fn last_activity(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn refreshed_minimum_and_reused_page_keep_the_original_deadline_order() -> Result<(), Error> {
        let limit = 2 * PAGE_SLOTS + 1;
        let mut rows = Slots::new(limit)?;
        let mut deadlines = Deadlines::new(limit, NonZeroU64::new(10).ok_or(Error::InvalidInput)?)?;
        for i in 0..limit {
            deadlines.reserve(rows.reserve_slot()?)?;
            let at = match i {
                0 => Some(100),
                1 => Some(102),
                PAGE_SLOTS => Some(101),
                i if i == limit - 1 => Some(100),
                _ => None,
            };
            let slot = rows
                .insert_reserved(Stamp(at.unwrap_or(0)))
                .map_err(|r| r.reason)?;
            if at.is_some() {
                deadlines.arm(&rows, slot, 102);
            }
        }

        let first = Slot::from_offset(0).ok_or(Error::Stale)?;
        let second = Slot::from_offset(1).ok_or(Error::Stale)?;
        let middle = Slot::from_offset(PAGE_SLOTS).ok_or(Error::Stale)?;
        let last = Slot::from_offset(limit - 1).ok_or(Error::Stale)?;
        rows.get_mut(first).ok_or(Error::Stale)?.0 = 106;
        deadlines.arm(&rows, first, 106);
        assert_eq!(deadlines.next_wakeup(), Some(110));

        deadlines.disarm(&rows, last);
        assert!(rows.remove(last).is_some());
        deadlines.reclaim(rows.extent());
        assert_eq!(deadlines.next_wakeup(), Some(111));

        deadlines.reserve(rows.reserve_slot()?)?;
        assert_eq!(
            rows.insert_reserved(Stamp(100)).map_err(|r| r.reason)?,
            last
        );
        deadlines.arm(&rows, last, 106);
        deadlines.advance(&rows, 111);
        assert_eq!(deadlines.next_wakeup(), Some(112));
        assert_eq!(deadlines.due_from(0), Some(middle));
        assert_eq!(deadlines.due_from(middle.after()), Some(last));

        deadlines.advance(&rows, 112);
        assert_eq!(deadlines.due_from(0), Some(second));
        assert_eq!(deadlines.next_wakeup(), Some(116));
        deadlines.advance(&rows, 116);
        assert_eq!(deadlines.due_from(0), Some(first));
        assert_eq!(deadlines.next_wakeup(), None);
        Ok(())
    }
}
