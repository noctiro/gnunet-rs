//! Bounded reverse routes with exact-key lookup and separate admission order.

use super::{Filter, Peer};
use crate::service::reserve_rows;
use alloc::vec::Vec;
use core::{
    alloc::Layout,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    ops::Range,
};
use gnunet_types::Error;
use gnunet_wire::official::dht::RouteOptions;

pub(super) struct Route<'id> {
    pub(super) peer: Peer<'id>,
    pub(super) key: [u8; 64],
    pub(super) kind: u32,
    pub(super) options: RouteOptions,
    pub(super) xquery: Vec<u8>,
    pub(super) filter: Filter,
    pub(super) until: u64,
    pub(super) cache_generation: Option<NonZeroU64>,
}

// Only used within one staged owner operation. Removed slots can be reused.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Slot(NonZeroU32);

impl Slot {
    fn new(index: usize) -> Result<Self, Error> {
        index
            .checked_add(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or(Error::Capacity)
    }

    const fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

struct Cell<'id> {
    route: Option<Route<'id>>,
    // A vacant cell reuses its older link for the free list.
    older_or_free: Option<Slot>,
    newer: Option<Slot>,
}

#[derive(Clone, Copy)]
enum Deadlines {
    AdmissionOrder,
    // A backward clock observation can put an earlier deadline behind the front.
    CachedMinimum(u64),
}

pub(super) struct ReverseRoutes<'id> {
    cells: Vec<Cell<'id>>,
    // Same-key slots are in original admission order. The index holds no keys
    // or filters of its own, so replacing a filter never moves a route.
    by_key: Vec<Slot>,
    oldest: Option<Slot>,
    newest: Option<Slot>,
    free: Option<Slot>,
    limit: NonZeroUsize,
    deadlines: Deadlines,
}

/// Keep the original routes stable until their common RESULT commits.
pub(super) struct PreparedSeen<'routes, 'id> {
    routes: &'routes mut ReverseRoutes<'id>,
    slots: Vec<Slot>,
    hash: [u8; 64],
}

impl PreparedSeen<'_, '_> {
    #[expect(
        clippy::expect_used,
        reason = "preparation checked each live route and the exclusive borrow prevents removal until commit"
    )]
    pub(super) fn apply(self) {
        for slot in self.slots {
            let route = self.routes.cells[slot.index()]
                .route
                .as_mut()
                .expect("a prepared reverse route remains live");
            route.filter.record_seen(self.hash);
        }
    }
}

impl<'id> ReverseRoutes<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        let limit = NonZeroUsize::new(limit).ok_or(Error::InvalidInput)?;
        u32::try_from(limit.get()).map_err(|_| Error::Capacity)?;
        Layout::array::<Cell<'id>>(limit.get()).map_err(|_| Error::Capacity)?;
        Layout::array::<Slot>(limit.get()).map_err(|_| Error::Capacity)?;
        Ok(Self {
            cells: Vec::new(),
            by_key: Vec::new(),
            oldest: None,
            newest: None,
            free: None,
            limit,
            deadlines: Deadlines::AdmissionOrder,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.by_key.len()
    }

    pub(super) fn matching(
        &self,
        key: &[u8; 64],
    ) -> impl Iterator<Item = (Slot, &Route<'id>)> + Clone {
        self.by_key[self.key_range(key)]
            .iter()
            .filter_map(|&slot| self.get(slot).map(|route| (slot, route)))
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        match self.deadlines {
            Deadlines::AdmissionOrder => self.deadline(self.oldest),
            Deadlines::CachedMinimum(until) => Some(until),
        }
    }

    pub(super) fn insert(&mut self, route: Route<'id>) -> Result<(), Error> {
        let slot = self.admit_slot()?;
        let at = self
            .by_key
            .partition_point(|&slot| self.get(slot).is_some_and(|row| row.key <= route.key));
        match self.deadlines {
            Deadlines::AdmissionOrder => {
                if self
                    .deadline(self.newest)
                    .is_some_and(|until| until > route.until)
                {
                    let minimum = self
                        .next_deadline()
                        .map_or(route.until, |first| first.min(route.until));
                    self.deadlines = Deadlines::CachedMinimum(minimum);
                }
            }
            Deadlines::CachedMinimum(minimum) => {
                self.deadlines = Deadlines::CachedMinimum(minimum.min(route.until));
            }
        }
        let cell = Cell {
            route: Some(route),
            older_or_free: self.newest,
            newer: None,
        };
        if self.free.is_some() {
            self.free = self.cells[slot.index()].older_or_free;
            self.cells[slot.index()] = cell;
        } else {
            self.cells.push(cell);
        }
        if let Some(last) = self.newest {
            self.cells[last.index()].newer = Some(slot);
        } else {
            self.oldest = Some(slot);
        }
        self.newest = Some(slot);
        self.by_key.insert(at, slot);
        Ok(())
    }

    pub(super) fn replace_request(
        &mut self,
        slot: Slot,
        options: RouteOptions,
        filter: Option<Filter>,
        cache_generation: Option<NonZeroU64>,
    ) {
        if let Some(filter) = filter {
            if let Some(route) = &mut self.cells[slot.index()].route {
                route.options = options;
                route.cache_generation = cache_generation;
                route.filter = filter;
            }
        } else {
            self.finish_request(slot, None);
        }
    }

    pub(super) fn finish_request(&mut self, slot: Slot, filter: Option<Filter>) {
        if let Some(filter) = filter {
            self.set_filter(slot, filter);
        } else {
            let _ = self.remove_one(slot);
            self.finish_removals(false);
        }
    }

    pub(super) fn prepare_seen(
        &mut self,
        slots: Vec<Slot>,
        hash: [u8; 64],
    ) -> Result<PreparedSeen<'_, 'id>, Error> {
        for slot in &slots {
            let route = self.cells[slot.index()]
                .route
                .as_mut()
                .ok_or(Error::Stale)?;
            route.filter.reserve_seen()?;
        }
        Ok(PreparedSeen {
            routes: self,
            slots,
            hash,
        })
    }

    pub(super) fn finish_replies(&mut self, key: &[u8; 64], updates: Vec<(Slot, Option<Filter>)>) {
        let removed_range = updates
            .iter()
            .any(|(_, filter)| filter.is_none())
            .then(|| self.key_range(key));
        let mut removed_minimum = false;
        for (slot, filter) in updates {
            if let Some(filter) = filter {
                self.set_filter(slot, filter);
            } else {
                removed_minimum |= self.vacate(slot);
            }
        }
        if let Some(range) = removed_range {
            // Terminal replies remove only members of this key. Compact this
            // run once, even when several original routes finish together.
            let mut kept = range.start;
            for index in range.start..range.end {
                let slot = self.by_key[index];
                if self.get(slot).is_some() {
                    self.by_key[kept] = slot;
                    kept += 1;
                }
            }
            drop(self.by_key.drain(kept..range.end));
            self.finish_removals(removed_minimum);
        }
    }

    pub(super) fn detach(&mut self, peer: Peer<'id>) {
        self.remove_if(|route| route.peer == peer);
    }

    pub(super) fn expire(&mut self, now: u64) {
        if self.next_deadline().is_none_or(|until| until > now) {
            return;
        }
        if matches!(self.deadlines, Deadlines::CachedMinimum(_)) {
            self.remove_if(|route| route.until <= now);
            return;
        }
        if self.deadline(self.newest).is_some_and(|until| until <= now) {
            self.clear();
            return;
        }
        let Some(first) = self.oldest else {
            return;
        };
        let second = self.cells[first.index()].newer;
        if self.deadline(second).is_none_or(|until| until > now) {
            self.remove_one(first);
        } else {
            while let Some(slot) = self.oldest
                && self.get(slot).is_some_and(|route| route.until <= now)
            {
                self.vacate(slot);
            }
            self.by_key
                .retain(|slot| self.cells[slot.index()].route.is_some());
        }
    }

    pub(super) fn clear(&mut self) {
        self.cells = Vec::new();
        self.by_key = Vec::new();
        self.oldest = None;
        self.newest = None;
        self.free = None;
        self.deadlines = Deadlines::AdmissionOrder;
    }

    fn get(&self, slot: Slot) -> Option<&Route<'id>> {
        self.cells[slot.index()].route.as_ref()
    }

    fn deadline(&self, slot: Option<Slot>) -> Option<u64> {
        self.get(slot?).map(|route| route.until)
    }

    fn key_range(&self, key: &[u8; 64]) -> Range<usize> {
        let first = self
            .by_key
            .partition_point(|&slot| self.get(slot).is_some_and(|route| &route.key < key));
        let tail = &self.by_key[first..];
        if tail
            .first()
            .and_then(|&slot| self.get(slot))
            .is_none_or(|route| &route.key != key)
        {
            return first..first;
        }
        let len =
            tail.partition_point(|&slot| self.get(slot).is_some_and(|route| &route.key == key));
        first..first + len
    }

    fn admit_slot(&mut self) -> Result<Slot, Error> {
        let limit = self.limit.get();
        if self.len() == limit {
            let oldest = self.oldest.ok_or(Error::Stale)?;
            return if self.remove_one(oldest) {
                Ok(oldest)
            } else {
                Err(Error::Stale)
            };
        }
        let needed = self.len() + 1;
        reserve_rows(&mut self.by_key, needed, limit)?;
        if let Some(slot) = self.free {
            Ok(slot)
        } else {
            let needed = self.cells.len() + 1;
            let slot = Slot::new(self.cells.len())?;
            reserve_rows(&mut self.cells, needed, limit)?;
            Ok(slot)
        }
    }

    fn set_filter(&mut self, slot: Slot, filter: Filter) {
        if let Some(route) = &mut self.cells[slot.index()].route {
            route.filter = filter;
        }
    }

    fn remove_one(&mut self, slot: Slot) -> bool {
        let Some(route) = self.get(slot) else {
            return false;
        };
        let range = self.key_range(&route.key);
        let Some(offset) = self.by_key[range.start..range.end]
            .iter()
            .position(|&candidate| candidate == slot)
        else {
            return false;
        };
        self.by_key.remove(range.start + offset);
        if self.vacate(slot) {
            self.rebuild_deadlines();
        }
        true
    }

    // Unlink the admission list and reclaim the slot. Return whether the
    // cached minimum was removed. The caller also removes the key index entry
    // before the next indexed operation.
    fn vacate(&mut self, slot: Slot) -> bool {
        let cell = &mut self.cells[slot.index()];
        let Some(route) = cell.route.take() else {
            return false;
        };
        let older = core::mem::replace(&mut cell.older_or_free, self.free);
        let newer = cell.newer.take();
        self.free = Some(slot);
        if let Some(older) = older {
            self.cells[older.index()].newer = newer;
        } else {
            self.oldest = newer;
        }
        if let Some(newer) = newer {
            self.cells[newer.index()].older_or_free = older;
        } else {
            self.newest = older;
        }
        matches!(self.deadlines, Deadlines::CachedMinimum(minimum) if minimum == route.until)
    }

    fn remove_if(&mut self, mut remove: impl FnMut(&Route<'id>) -> bool) {
        let mut kept = 0;
        let mut removed_minimum = false;
        for index in 0..self.by_key.len() {
            let slot = self.by_key[index];
            if self.get(slot).is_some_and(&mut remove) {
                removed_minimum |= self.vacate(slot);
            } else {
                self.by_key[kept] = slot;
                kept += 1;
            }
        }
        self.by_key.truncate(kept);
        self.finish_removals(removed_minimum);
    }

    fn finish_removals(&mut self, removed_minimum: bool) {
        if self.by_key.is_empty() {
            self.clear();
        } else if removed_minimum {
            self.rebuild_deadlines();
        }
    }

    fn rebuild_deadlines(&mut self) {
        let deadlines = core::iter::successors(self.oldest, |slot| self.cells[slot.index()].newer)
            .filter_map(|slot| self.get(slot).map(|route| route.until));
        self.deadlines = if deadlines.clone().is_sorted() {
            Deadlines::AdmissionOrder
        } else {
            deadlines
                .min()
                .map_or(Deadlines::AdmissionOrder, Deadlines::CachedMinimum)
        };
    }
}
