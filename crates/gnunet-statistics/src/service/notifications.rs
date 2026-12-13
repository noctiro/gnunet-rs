//! A global FIFO and per-client queues over the same pending notifications.

use super::{
    ClientId, Statistics,
    slots::{Cell, FLAG_BIT, Slot, Slots},
    watches::Watch,
};
use core::num::NonZeroU32;
use gnunet_types::Error;
use gnunet_wire::official::statistics::{SET_PERSISTENT, WatchValue};

/// An owned, queued WATCH_VALUE effect, addressed to a live connection generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notification {
    /// Connection that owns this watch. This is never a wire peer identity.
    pub client: ClientId,
    /// Connection-local watch number, starting at zero.
    pub wid: u32,
    /// Current unsigned value.
    pub value: u64,
    /// Persistence marker when this notification was generated.
    pub persistent: bool,
}

impl Notification {
    /// Complete official WATCH_VALUE wire size.
    pub const ENCODED_LEN: usize = WatchValue::ENCODED_LEN;

    /// Encode the official WATCH_VALUE with a zero reserved field.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        WatchValue {
            flags: if self.persistent { SET_PERSISTENT } else { 0 },
            wid: self.wid,
            reserved: 0,
            value: self.value,
        }
        .encode(output)
    }
}

// A live event pins its original watch. The high bit records persistence at
// enqueue time; the watch supplies the client generation and WID.
#[derive(Clone, Copy)]
struct Origin(NonZeroU32);

impl Origin {
    fn new(watch: Slot<Watch>, persistent: bool) -> Self {
        Self(watch.word() | if persistent { FLAG_BIT } else { 0 })
    }

    fn watch(self) -> Option<Slot<Watch>> {
        NonZeroU32::new(self.0.get() & !FLAG_BIT).map(Slot::from_word)
    }

    const fn persistent(self) -> bool {
        self.0.get() & FLAG_BIT != 0
    }
}

#[derive(Clone, Copy)]
pub(super) struct Queued {
    value: u64,
    origin: Option<Origin>,
    previous: Option<Slot<Self>>,
    next: Option<Slot<Self>>,
    owned_next: Option<Slot<Self>>,
}

impl Queued {
    fn notification<const N: usize>(&self, watches: &Slots<Watch, N>) -> Option<Notification> {
        let origin = self.origin?;
        let watch = &watches[origin.watch()?];
        Some(Notification {
            client: watch.client,
            wid: watch.wid,
            value: self.value,
            persistent: origin.persistent(),
        })
    }
}

impl Cell for Queued {
    const EMPTY: Self = Self {
        value: 0,
        origin: None,
        previous: None,
        next: None,
        owned_next: None,
    };

    fn recycled(next: Option<Slot<Self>>) -> Self {
        Self {
            next,
            ..Self::EMPTY
        }
    }

    fn next_free(&self) -> Option<Slot<Self>> {
        debug_assert!(self.origin.is_none());
        self.next
    }
}

pub(super) struct Queue {
    first: Option<Slot<Queued>>,
    last: Option<Slot<Queued>>,
}

impl Queue {
    pub(super) const EMPTY: Self = Self {
        first: None,
        last: None,
    };
}

pub(super) struct Notifications<const N: usize> {
    pub(super) slots: Slots<Queued, N>,
    order: Queue,
    #[cfg(feature = "alloc")]
    reclaim_on_drain: bool,
}

impl<const N: usize> Notifications<N> {
    pub(super) const fn new() -> Self {
        Self {
            slots: Slots::new(),
            order: Queue::EMPTY,
            #[cfg(feature = "alloc")]
            reclaim_on_drain: false,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn allocated() -> Self {
        Self {
            slots: Slots::allocated(),
            order: Queue::EMPTY,
            reclaim_on_drain: false,
        }
    }

    pub(super) fn push(
        &mut self,
        owner: &mut Queue,
        watch: Slot<Watch>,
        value: u64,
        persistent: bool,
    ) {
        let slot = self.slots.insert(Queued {
            value,
            origin: Some(Origin::new(watch, persistent)),
            previous: self.order.last,
            ..Queued::EMPTY
        });
        if let Some(previous) = self.order.last {
            self.slots[previous].next = Some(slot);
        } else {
            self.order.first = Some(slot);
        }
        self.order.last = Some(slot);

        if let Some(previous) = owner.last {
            self.slots[previous].owned_next = Some(slot);
        } else {
            owner.first = Some(slot);
        }
        owner.last = Some(slot);
    }

    fn remove_first_for(&mut self, owner: &mut Queue, slot: Slot<Queued>) {
        // The first event globally is also first for its connection. A
        // disconnect likewise removes its own events oldest first.
        debug_assert_eq!(owner.first.map(Slot::index), Some(slot.index()));
        let event = self.slots[slot];
        owner.first = event.owned_next;
        if owner.first.is_none() {
            owner.last = None;
        }
        if let Some(previous) = event.previous {
            self.slots[previous].next = event.next;
        } else {
            self.order.first = event.next;
        }
        if let Some(next) = event.next {
            self.slots[next].previous = event.previous;
        } else {
            self.order.last = event.previous;
        }
        self.slots.remove(slot);
    }

    pub(super) fn clear(&mut self, owner: &mut Queue) {
        while let Some(slot) = owner.first {
            self.remove_first_for(owner, slot);
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn reclaim_after_disconnect(&mut self, watches: usize) {
        self.reclaim_on_drain = self.order.first.is_some();
        if !self.reclaim_on_drain {
            self.slots.reclaim(watches.max(4), 0);
        }
    }
}

impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    /// Copy the oldest unconsumed effect. Encode/send successfully before consuming it.
    #[must_use]
    pub fn notification(&self) -> Option<Notification> {
        self.events.slots[self.events.order.first?].notification(&self.watches)
    }

    /// Consume exactly the oldest effect after host queue admission, in O(1).
    /// This is not a physical-write or service/durable acknowledgement.
    pub fn consume_notification(&mut self) -> Option<Notification> {
        let slot = self.events.order.first?;
        let notification = self.events.slots[slot].notification(&self.watches)?;
        let client = &mut self.clients[notification.client.0.index as usize];
        self.events.remove_first_for(&mut client.events, slot);
        #[cfg(feature = "alloc")]
        if self.events.reclaim_on_drain && self.events.order.first.is_none() {
            self.events.reclaim_after_disconnect(self.watches.len());
        }
        Some(notification)
    }
}
