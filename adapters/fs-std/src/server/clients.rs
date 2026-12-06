//! Native sockets indexed by their original protocol slots.

use gnunet_fs::service::{ClientId, Service};
use gnunet_service_runtime::{
    framing::{Class, Framed, OwnedFrame},
    readiness::ReadySlots,
};
use gnunet_types::Error;
use gnunet_wire::official::fs::Response;
use std::{alloc::Layout, num::NonZeroU32, task::Waker};

type Link = Option<NonZeroU32>;

fn link(index: usize) -> Link {
    NonZeroU32::new(u32::try_from(index).ok()?.checked_add(1)?)
}

fn offset(index: NonZeroU32) -> usize {
    index.get() as usize - 1
}

#[derive(Clone, Copy)]
pub(super) enum Dependency {
    Index,
    Signer,
}

#[derive(Default)]
struct Queue {
    head: Link,
    tail: Link,
}

#[derive(Default)]
struct Slot {
    row: Link,
    waiting: Option<Dependency>,
    previous: Link,
    next: Link,
}

#[derive(Default)]
struct Slots {
    entries: Vec<Slot>,
    index: Queue,
    signer: Queue,
}

impl Slots {
    fn queue_mut(&mut self, dependency: Dependency) -> &mut Queue {
        match dependency {
            Dependency::Index => &mut self.index,
            Dependency::Signer => &mut self.signer,
        }
    }

    fn park(&mut self, slot: usize, dependency: Dependency) {
        if self.entries[slot].waiting.is_some() {
            return;
        }
        let item = link(slot);
        let queue = self.queue_mut(dependency);
        let previous = queue.tail;
        queue.tail = item;
        if previous.is_none() {
            queue.head = item;
        }
        if let Some(previous) = previous {
            self.entries[offset(previous)].next = item;
        }
        self.entries[slot].waiting = Some(dependency);
        self.entries[slot].previous = previous;
    }

    fn unpark(&mut self, slot: usize) {
        let entry = &mut self.entries[slot];
        let Some(dependency) = entry.waiting.take() else {
            return;
        };
        let previous = entry.previous.take();
        let next = entry.next.take();
        let queue = self.queue_mut(dependency);
        if previous.is_none() {
            queue.head = next;
        }
        if next.is_none() {
            queue.tail = previous;
        }
        if let Some(previous) = previous {
            self.entries[offset(previous)].next = next;
        }
        if let Some(next) = next {
            self.entries[offset(next)].previous = previous;
        }
    }
}

pub(super) struct RequestSlot<'a> {
    slots: &'a mut Slots,
    index: usize,
}

impl RequestSlot<'_> {
    // A request can acquire its dependency when it is idle and there is no
    // older eligible waiter. A socket with pending output leaves the queue.
    pub(super) fn acquire(self, dependency: Dependency, idle: bool) -> bool {
        let head = self.slots.queue_mut(dependency).head;
        if idle && head.is_none_or(|head| offset(head) == self.index) {
            self.slots.unpark(self.index);
            true
        } else {
            self.slots.park(self.index, dependency);
            false
        }
    }
}

pub(super) struct Peer<'id> {
    pub(super) client: ClientId<'id>,
    pub(super) framed: Framed<u64>,
    pub(super) control: bool,
    wake: Waker,
}

pub(super) struct Clients<'id> {
    // Only compact indexes span the protocol slot space. Heavier socket
    // rows stay packed and can move without changing readiness or wait links.
    slots: Slots,
    rows: Vec<Peer<'id>>,
    ready: ReadySlots,
    limit: usize,
    slot_limit: usize,
}

fn reserve<T>(entries: &mut Vec<T>, required: usize, limit: usize) -> Result<(), Error> {
    if required > limit {
        return Err(Error::Capacity);
    }
    if required > entries.capacity() {
        let capacity = entries
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(limit);
        entries
            .try_reserve_exact(capacity - entries.len())
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

fn release_spare<T>(entries: &mut Vec<T>) {
    let len = entries.len();
    if entries.capacity() > len.saturating_mul(4).max(16) {
        entries.shrink_to(len.saturating_mul(2));
    }
}

impl<'id> Clients<'id> {
    pub(super) fn new(limit: usize, slot_limit: usize) -> Result<Self, Error> {
        let limit = limit.min(slot_limit);
        Layout::array::<Peer<'id>>(limit).map_err(|_| Error::Capacity)?;
        Layout::array::<Slot>(slot_limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            slots: Slots::default(),
            rows: Vec::new(),
            ready: ReadySlots::new(slot_limit)?,
            limit,
            slot_limit,
        })
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.len() == self.limit
    }

    pub(super) fn attach(
        &mut self,
        service: &mut Service<'id, '_, '_>,
        framed: Framed<u64>,
    ) -> Result<(), Error> {
        let slot = service.next_client_slot().ok_or(Error::Capacity)?;
        self.reserve(slot)?;
        let client = service.connect()?;
        if let Err(error) = self.insert(client, framed) {
            service.disconnect(client)?;
            return Err(error);
        }
        Ok(())
    }

    fn reserve(&mut self, slot: usize) -> Result<(), Error> {
        self.ready.reserve(slot)?;
        reserve(&mut self.slots.entries, slot + 1, self.slot_limit)?;
        let count = self.rows.len() + 1;
        reserve(&mut self.rows, count, self.limit)
    }

    fn insert(&mut self, client: ClientId<'id>, framed: Framed<u64>) -> Result<(), Error> {
        let slot = client.slot_index();
        let row = link(self.rows.len()).ok_or(Error::Capacity)?;
        if self.row_index(slot).is_some() {
            return Err(Error::Conflict);
        }
        let wake = self.ready.install(slot)?;
        if self.slots.entries.len() <= slot {
            self.slots.entries.resize_with(slot + 1, Slot::default);
        }
        self.slots.entries[slot].row = Some(row);
        self.rows.push(Peer {
            client,
            framed,
            control: false,
            wake,
        });
        Ok(())
    }

    fn row_index(&self, slot: usize) -> Option<usize> {
        self.slots.entries.get(slot)?.row.map(offset)
    }

    fn find(&self, client: ClientId<'id>) -> Option<usize> {
        let row = self.row_index(client.slot_index())?;
        (self.rows[row].client == client).then_some(row)
    }

    pub(super) fn contains(&self, client: ClientId<'id>) -> bool {
        self.find(client).is_some()
    }

    pub(super) fn output_available(&self, client: ClientId<'id>) -> bool {
        self.find(client)
            .is_some_and(|row| self.rows[row].framed.queued_frames() == 0)
    }

    pub(super) fn end_control(&mut self, client: ClientId<'id>) {
        if let Some(row) = self.find(client) {
            self.rows[row].control = false;
        }
    }

    pub(super) fn enqueue(
        &mut self,
        client: ClientId<'id>,
        frame: OwnedFrame,
    ) -> Result<(), Error> {
        self.publish(client, |framed| {
            framed
                .enqueue_owned(frame, client.value(), Class::Ordinary)
                .map_err(|failure| failure.reason)
        })
    }

    pub(super) fn encode_response(
        &mut self,
        client: ClientId<'id>,
        response: Response<'_>,
    ) -> Result<(), Error> {
        let len = response.encoded_len()?;
        self.publish(client, |framed| {
            framed
                .send_queue()
                .enqueue_encoded(len, client.value(), Class::Ordinary, |out| {
                    response.encode(out)
                })
        })
    }

    fn publish(
        &mut self,
        client: ClientId<'id>,
        enqueue: impl FnOnce(&mut Framed<u64>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let row = self.find(client).ok_or(Error::Stale)?;
        enqueue(&mut self.rows[row].framed)?;
        let slot = client.slot_index();
        self.slots.unpark(slot);
        self.ready.schedule(slot);
        Ok(())
    }

    pub(super) fn remove(&mut self, client: ClientId<'id>) -> Option<Peer<'id>> {
        let row = self.find(client)?;
        let slot = client.slot_index();
        self.ready.remove(slot);
        self.slots.unpark(slot);
        self.slots.entries[slot].row = None;
        let peer = self.rows.swap_remove(row);
        if let Some(moved) = self.rows.get(row) {
            self.slots.entries[moved.client.slot_index()].row = link(row);
        }
        while self
            .slots
            .entries
            .last()
            .is_some_and(|slot| slot.row.is_none())
        {
            self.slots.entries.pop();
        }
        release_spare(&mut self.slots.entries);
        release_spare(&mut self.rows);
        Some(peer)
    }

    pub(super) fn last(&self) -> Option<ClientId<'id>> {
        self.rows.last().map(|row| row.client)
    }

    pub(super) fn retire_all(&mut self) {
        self.ready.clear();
        self.slots = Slots::default();
        for mut peer in self.rows.drain(..) {
            peer.framed.retire();
        }
    }

    pub(super) fn begin(&self, owner: &Waker, idle: impl Fn(Dependency) -> bool) {
        for (dependency, head) in [
            (Dependency::Index, self.slots.index.head),
            (Dependency::Signer, self.slots.signer.head),
        ] {
            if let Some(head) = head
                && idle(dependency)
            {
                self.ready.schedule(offset(head));
            }
        }
        self.ready.begin(owner);
    }

    pub(super) fn pop(&self) -> Option<(usize, Waker)> {
        let slot = self.ready.pop()?;
        let row = self.row_index(slot)?;
        Some((slot, self.rows[row].wake.clone()))
    }

    pub(super) fn poll_parts(&mut self, slot: usize) -> Option<(&mut Peer<'id>, RequestSlot<'_>)> {
        let row = self.row_index(slot)?;
        Some((
            &mut self.rows[row],
            RequestSlot {
                slots: &mut self.slots,
                index: slot,
            },
        ))
    }

    pub(super) fn reschedule(&self, slot: usize) {
        self.ready.schedule(slot);
    }

    pub(super) fn has_ready(&self) -> bool {
        self.ready.is_pending()
    }
}
