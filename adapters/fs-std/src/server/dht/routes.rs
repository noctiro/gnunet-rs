//! Bounded FS associations with stable slots and indexes over original targets.

use gnunet_dht_client_host::{Cancel, GetId};
use gnunet_resources::{
    PackedSlot, try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity,
};
use gnunet_service_runtime::clock::Bounds;
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::collections::VecDeque;
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct RouteId {
    slot: PackedSlot,
    pub(super) serial: u64,
}

#[derive(Clone, Copy)]
enum State {
    Active(Bounds),
    Draining { hard: Instant, notify: bool },
    Ended,
}

struct Route<'id> {
    serial: u64,
    get: GetId<'id>,
    state: State,
}

#[derive(Default)]
struct Slot<'id> {
    route: Option<Route<'id>>,
    free: Option<PackedSlot>,
    logical: Cell,
    native: Cell,
    fence: Cell,
    ended: Cell,
}

impl Slot<'_> {
    fn logical_target(&self) -> Option<(u64, u64)> {
        let route = self.route.as_ref()?;
        match route.state {
            State::Active(bounds) => Some((bounds.expires(), route.serial)),
            _ => None,
        }
    }

    fn native_target(&self) -> Option<(Instant, u64)> {
        let route = self.route.as_ref()?;
        match route.state {
            State::Active(bounds) => Some((bounds.hard(), route.serial)),
            _ => None,
        }
    }

    fn fence_target(&self) -> Option<(Instant, u64)> {
        let route = self.route.as_ref()?;
        match route.state {
            State::Draining { hard, .. } => Some((hard, route.serial)),
            _ => None,
        }
    }

    fn ended_key(&self) -> Option<u64> {
        let route = self.route.as_ref()?;
        matches!(route.state, State::Ended).then_some(route.serial)
    }
}

#[derive(Default)]
struct Indexes {
    logical: Heap,
    native: Heap,
    fence: Heap,
    ended: Heap,
}

impl Indexes {
    fn update(&mut self, slots: &mut [Slot<'_>], index: usize) {
        self.logical
            .update(slots, index, |s| &mut s.logical, |s, _| s.logical_target());
        self.native
            .update(slots, index, |s| &mut s.native, |s, _| s.native_target());
        self.fence
            .update(slots, index, |s| &mut s.fence, |s, _| s.fence_target());
        self.ended
            .update(slots, index, |s| &mut s.ended, |s, _| s.ended_key());
    }
}

pub(super) struct Routes<'id> {
    limit: usize,
    slots: Vec<Slot<'id>>,
    // Both the FS serial and the DHT GET diagnostic increase on admission.
    // Keep one searchable order and verify the complete branded GET on lookup.
    order: VecDeque<PackedSlot>,
    free: Option<PackedSlot>,
    indexes: Indexes,
    last: u64,
}

pub(super) struct Admission<'table, 'id> {
    routes: &'table mut Routes<'id>,
    serial: u64,
    slot: PackedSlot,
}

impl<'id> Admission<'_, 'id> {
    pub(super) fn commit(self, get: GetId<'id>, bounds: Bounds) {
        let routes = self.routes;
        let index = self.slot.offset();
        if let Some(free) = routes.free {
            debug_assert!(free == self.slot);
            routes.free = routes.slots[index].free.take();
        } else {
            debug_assert!(index == routes.slots.len());
            routes.slots.push(Slot::default());
        }
        debug_assert!(routes.order.back().is_none_or(|slot| {
            routes.slots[slot.offset()]
                .route
                .as_ref()
                .is_some_and(|row| row.get.diagnostic() < get.diagnostic())
        }));
        routes.slots[index].route = Some(Route {
            serial: self.serial,
            get,
            state: State::Active(bounds),
        });
        routes.order.push_back(self.slot);
        routes.last = self.serial;
        routes.indexes.update(&mut routes.slots, index);
    }
}

impl<'id> Routes<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        u32::try_from(limit).map_err(|_| Error::Capacity)?;
        validate_array_capacity::<Slot<'id>>(limit)?;
        validate_array_capacity::<PackedSlot>(limit)?;
        Ok(Self {
            limit,
            slots: Vec::new(),
            order: VecDeque::new(),
            free: None,
            indexes: Indexes::default(),
            last: 0,
        })
    }

    pub(super) fn can_admit(&self, serial: u64) -> Result<bool, Error> {
        if serial <= self.last {
            return Err(Error::StaleGeneration);
        }
        Ok(self.order.len() < self.limit)
    }

    pub(super) fn reserve(&mut self, serial: u64) -> Result<Admission<'_, 'id>, Error> {
        if !self.can_admit(serial)? {
            return Err(Error::Capacity);
        }
        try_reserve_bounded_deque(&mut self.order, self.limit, 1)?;
        let slot = if let Some(slot) = self.free {
            slot
        } else {
            try_reserve_bounded(&mut self.slots, self.limit, 1)?;
            PackedSlot::from_offset(self.slots.len()).ok_or(Error::Capacity)?
        };
        Ok(Admission {
            routes: self,
            serial,
            slot,
        })
    }

    fn find(&self, value: u64, select: impl Fn(&Route<'id>) -> u64) -> Option<usize> {
        self.order
            .binary_search_by_key(&Some(value), |slot| {
                self.slots[slot.offset()].route.as_ref().map(&select)
            })
            .ok()
    }

    pub(super) fn by_serial(&self, serial: u64) -> Option<RouteId> {
        let slot = self.order[self.find(serial, |route| route.serial)?];
        Some(RouteId { slot, serial })
    }

    pub(super) fn by_get(&self, get: GetId<'id>) -> Option<RouteId> {
        let slot = self.order[self.find(get.diagnostic(), |route| route.get.diagnostic())?];
        let route = self.slots[slot.offset()].route.as_ref()?;
        (route.get == get).then_some(RouteId {
            slot,
            serial: route.serial,
        })
    }

    fn id_at(&self, index: usize) -> Option<RouteId> {
        let serial = self.slots.get(index)?.route.as_ref()?.serial;
        Some(RouteId {
            slot: PackedSlot::from_offset(index)?,
            serial,
        })
    }

    fn row(&self, id: RouteId) -> Option<&Route<'id>> {
        self.slots
            .get(id.slot.offset())?
            .route
            .as_ref()
            .filter(|route| route.serial == id.serial)
    }

    pub(super) fn active(&self, id: RouteId) -> Option<(GetId<'id>, Bounds)> {
        let row = self.row(id)?;
        match row.state {
            State::Active(bounds) => Some((row.get, bounds)),
            _ => None,
        }
    }

    pub(super) fn active_at(&self, index: usize) -> Option<RouteId> {
        let id = self.id_at(index)?;
        self.active(id).map(|_| id)
    }

    pub(super) fn extent(&self) -> usize {
        self.slots.len()
    }

    fn set_state(&mut self, id: RouteId, state: State) {
        let index = id.slot.offset();
        if let Some(row) = self
            .slots
            .get_mut(index)
            .and_then(|slot| slot.route.as_mut())
            && row.serial == id.serial
        {
            row.state = state;
            self.indexes.update(&mut self.slots, index);
        }
    }

    fn remove(&mut self, id: RouteId) {
        let Some(at) = self.find(id.serial, |route| route.serial) else {
            return;
        };
        if self.order[at] != id.slot {
            return;
        }
        self.order.remove(at);
        let index = id.slot.offset();
        self.slots[index].route = None;
        // A vacant record can still carry another slot's heap rank.
        self.indexes.update(&mut self.slots, index);
        self.slots[index].free = self.free;
        self.free = Some(id.slot);
        if self.order.is_empty() && self.slots.capacity() > 4 {
            self.clear();
        }
    }

    pub(super) fn stopped(&mut self, id: RouteId, result: Cancel, notify: bool) {
        let Some((_, bounds)) = self.active(id) else {
            return;
        };
        match result {
            Cancel::Draining => self.set_state(
                id,
                State::Draining {
                    hard: bounds.hard(),
                    notify,
                },
            ),
            Cancel::BeforeIssue if notify => self.set_state(id, State::Ended),
            Cancel::BeforeIssue => self.remove(id),
        }
    }

    pub(super) fn suppress_end(&mut self, id: RouteId) {
        match self.row(id).map(|route| route.state) {
            Some(State::Draining { hard, notify: true }) => self.set_state(
                id,
                State::Draining {
                    hard,
                    notify: false,
                },
            ),
            Some(State::Ended) => self.remove(id),
            _ => {}
        }
    }

    pub(super) fn settle(&mut self, id: RouteId) {
        match self.row(id).map(|route| route.state) {
            Some(State::Draining { notify: true, .. }) => self.set_state(id, State::Ended),
            Some(State::Draining { notify: false, .. }) => self.remove(id),
            _ => {}
        }
    }

    pub(super) fn settle_draining(&mut self) {
        while let Some((id, _)) = self.next_fence() {
            self.settle(id);
        }
    }

    pub(super) fn next_logical(&self) -> Option<(RouteId, u64)> {
        let index = self.indexes.logical.first(&self.slots, |s| &s.logical)?;
        Some((self.id_at(index)?, self.slots[index].logical_target()?.0))
    }

    pub(super) fn next_native(&self) -> Option<(RouteId, Instant)> {
        let index = self.indexes.native.first(&self.slots, |s| &s.native)?;
        Some((self.id_at(index)?, self.slots[index].native_target()?.0))
    }

    pub(super) fn next_fence(&self) -> Option<(RouteId, Instant)> {
        let index = self.indexes.fence.first(&self.slots, |s| &s.fence)?;
        Some((self.id_at(index)?, self.slots[index].fence_target()?.0))
    }

    pub(super) fn native_target(&self) -> Option<Instant> {
        match (self.next_native(), self.next_fence()) {
            (Some((_, active)), Some((_, draining))) => Some(active.min(draining)),
            (Some((_, target)), None) | (None, Some((_, target))) => Some(target),
            (None, None) => None,
        }
    }

    pub(super) fn ended(&mut self) -> Option<u64> {
        let index = self.indexes.ended.first(&self.slots, |s| &s.ended)?;
        let id = self.id_at(index)?;
        self.remove(id);
        Some(id.serial)
    }

    pub(super) fn clear(&mut self) {
        self.slots = Vec::new();
        self.order = VecDeque::new();
        self.indexes = Indexes::default();
        self.free = None;
    }
}
