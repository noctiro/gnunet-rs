//! One queue position per slot, with no allocation on scheduling or removal.

use gnunet_resources::PackedSlot;
use std::mem;

#[derive(Default)]
pub(super) struct Links {
    previous: Option<PackedSlot>,
    next: Option<PackedSlot>,
}

#[derive(Default)]
pub(super) struct Fifo {
    first: Option<PackedSlot>,
    last: Option<PackedSlot>,
    len: u32,
}

impl Fifo {
    pub(super) fn len(&self) -> usize {
        self.len as usize
    }

    pub(super) fn schedule<T: ?Sized>(
        &mut self,
        rows: &mut T,
        slot: PackedSlot,
        links: impl Fn(&mut T, PackedSlot) -> &mut Links,
    ) {
        let row = links(rows, slot);
        if row.previous.is_some() || self.first == Some(slot) {
            return;
        }
        row.previous = self.last;
        if let Some(last) = self.last {
            links(rows, last).next = Some(slot);
        } else {
            self.first = Some(slot);
        }
        self.last = Some(slot);
        self.len += 1;
    }

    pub(super) fn remove<T: ?Sized>(
        &mut self,
        rows: &mut T,
        slot: PackedSlot,
        links: impl Fn(&mut T, PackedSlot) -> &mut Links,
    ) {
        let row = links(rows, slot);
        if row.previous.is_none() && self.first != Some(slot) {
            return;
        }
        let Links { previous, next } = mem::take(row);
        if let Some(previous) = previous {
            links(rows, previous).next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            links(rows, next).previous = previous;
        } else {
            self.last = previous;
        }
        self.len -= 1;
    }

    pub(super) fn pop<T: ?Sized>(
        &mut self,
        rows: &mut T,
        links: impl Fn(&mut T, PackedSlot) -> &mut Links,
    ) -> Option<PackedSlot> {
        let slot = self.first?;
        self.remove(rows, slot, links);
        Some(slot)
    }
}
