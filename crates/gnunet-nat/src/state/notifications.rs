use super::{Advertised, Error, EventKind, SocketAddress};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use gnunet_resources::try_reserve_bounded;

#[cfg(test)]
mod tests;

struct Ordered<T> {
    batch: u64,
    item: T,
}

#[derive(Clone, Copy)]
pub(super) enum OneShot {
    GlobalHint { ip: [u8; 4] },
    Reversal { ip: [u8; 4], port: u16 },
}

impl From<OneShot> for EventKind {
    fn from(value: OneShot) -> Self {
        match value {
            OneShot::GlobalHint { ip } => Self::GlobalHint { ip },
            OneShot::Reversal { ip, port } => Self::Reverse {
                remote: SocketAddress::V4 { ip, port },
            },
        }
    }
}

#[derive(Default)]
pub(super) struct Inbox {
    head: Option<usize>,
    tail: Option<usize>,
}

struct Slot {
    event: Option<Ordered<OneShot>>,
    next: Option<usize>,
}

/// A shared budget for one-shot recipients. Each inbox owns its own FIFO, with
/// recycled storage shared by all inboxes so slow clients cannot multiply the
/// allocation budget across registrations.
#[derive(Default)]
pub(super) struct OneShots {
    slots: Vec<Slot>,
    free: Option<usize>,
    len: usize,
}

impl OneShots {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn reserve(&mut self, recipients: usize, limit: usize) -> Result<(), Error> {
        if recipients > limit {
            return Err(Error::Capacity);
        }
        if recipients > limit - self.len {
            return Err(Error::WouldBlock);
        }
        let unused = self.slots.len() - self.len;
        try_reserve_bounded(&mut self.slots, limit, recipients.saturating_sub(unused))
    }

    /// Append one of the recipients reserved by the caller before fanout.
    pub(super) fn push(&mut self, inbox: &mut Inbox, batch: u64, item: OneShot) {
        let slot = Slot {
            event: Some(Ordered { batch, item }),
            next: None,
        };
        let index = if let Some(index) = self.free {
            self.free = core::mem::replace(&mut self.slots[index], slot).next;
            index
        } else {
            let index = self.slots.len();
            self.slots.push(slot);
            index
        };
        if let Some(tail) = inbox.tail.replace(index) {
            self.slots[tail].next = Some(index);
        } else {
            inbox.head = Some(index);
        }
        self.len += 1;
    }

    pub(super) fn first_batch(&self, inbox: &Inbox) -> Option<u64> {
        self.slots[inbox.head?]
            .event
            .as_ref()
            .map(|event| event.batch)
    }

    pub(super) fn take(&mut self, inbox: &mut Inbox) -> Option<EventKind> {
        let index = inbox.head?;
        let slot = &mut self.slots[index];
        let event = slot.event.take()?;
        inbox.head = core::mem::replace(&mut slot.next, self.free);
        if inbox.head.is_none() {
            inbox.tail = None;
        }
        self.free = Some(index);
        self.len -= 1;
        Some(event.item.into())
    }

    pub(super) fn clear(&mut self, mut inbox: Inbox) {
        while self.take(&mut inbox).is_some() {}
    }
}

#[derive(Clone, Copy)]
struct Delta {
    added: bool,
    value: Advertised,
}

fn changes<'a>(
    before: &'a [Advertised],
    after: &'a [Advertised],
) -> impl Iterator<Item = Delta> + 'a {
    before
        .iter()
        .filter(|v| !after.contains(v))
        .map(|&value| Delta {
            added: false,
            value,
        })
        .chain(
            after
                .iter()
                .filter(|v| !before.contains(v))
                .map(|&value| Delta { added: true, value }),
        )
}

/// A queued removal refers to an addition already handed to this source's
/// transport. Remaining additions belong to the current snapshot. Each set
/// therefore contains at most the registration's effective-address limit.
#[derive(Default)]
pub(super) struct SnapshotQueue(VecDeque<Ordered<Delta>>);

impl SnapshotQueue {
    fn pending_add(&self, delta: Delta) -> Option<usize> {
        if delta.added {
            return None;
        }
        self.0
            .iter()
            .rposition(|entry| entry.item.added && entry.item.value == delta.value)
    }

    /// Reserve the peak size of this exact transition before any source commits.
    pub(super) fn reserve(
        &mut self,
        before: &[Advertised],
        after: &[Advertised],
    ) -> Result<(), Error> {
        let mut count = self.0.len();
        let mut peak = count;
        for delta in changes(before, after) {
            if self.pending_add(delta).is_some() {
                count -= 1;
            } else {
                count = count.checked_add(1).ok_or(Error::Overflow)?;
                peak = peak.max(count);
            }
        }
        self.0
            .try_reserve_exact(peak - self.0.len())
            .map_err(|_| Error::Capacity)
    }

    pub(super) fn commit(&mut self, batch: u64, before: &[Advertised], after: &[Advertised]) {
        for delta in changes(before, after) {
            if let Some(pos) = self.pending_add(delta) {
                self.0.remove(pos);
            } else {
                self.0.push_back(Ordered { batch, item: delta });
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn first_batch(&self) -> Option<u64> {
        self.0.front().map(|entry| entry.batch)
    }

    pub(super) fn take(&mut self) -> Option<EventKind> {
        let Delta { added, value } = self.0.pop_front()?.item;
        Some(EventKind::AddressChange { added, value })
    }
}
