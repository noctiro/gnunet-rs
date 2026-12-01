//! Exact element identity lookup over the caller's fixed slot table.

use super::{ElementSlot, Row, StoredElement};
use core::num::NonZeroU64;

type Link = Option<Row>;

pub(super) struct Cell {
    // This row hosts a bucket independently of whether it holds an element.
    head: Link,
    next: Link,
}

impl Cell {
    pub(super) const EMPTY: Self = Self {
        head: None,
        next: None,
    };
}

pub(super) fn find(
    slots: &[ElementSlot<'_>],
    serial: NonZeroU64,
    hash: &[u8; 64],
) -> Option<usize> {
    if slots.is_empty() {
        return None;
    }
    let mut link = slots[bucket(slots.len(), serial, hash)].identity.head;
    while let Some(node) = link {
        let row = node.index();
        let slot = &slots[row];
        if slot.stored.set_serial == Some(serial) && &slot.stored.hash == hash {
            return Some(row);
        }
        link = slot.identity.next;
    }
    None
}

pub(super) fn insert(
    slots: &mut [ElementSlot<'_>],
    row: usize,
    serial: NonZeroU64,
    element_type: u16,
    hash: [u8; 64],
) {
    let bucket = bucket(slots.len(), serial, &hash);
    debug_assert!(slots[row].stored.set_serial.is_none());
    slots[row].identity.next = slots[bucket].identity.head;
    slots[bucket].identity.head = Some(Row::at(row));
    slots[row].stored = StoredElement {
        set_serial: Some(serial),
        element_type,
        hash,
        ..StoredElement::EMPTY
    };
}

pub(super) fn remove(slots: &mut [ElementSlot<'_>], row: usize) {
    let element = &slots[row].stored;
    let Some(serial) = element.set_serial else {
        return;
    };
    let bucket = bucket(slots.len(), serial, &element.hash);
    let mut previous = None;
    let mut link = slots[bucket].identity.head;
    while let Some(node) = link
        && node.index() != row
    {
        let index = node.index();
        previous = Some(index);
        link = slots[index].identity.next;
    }
    assert!(
        link.is_some(),
        "retained element is missing from its bucket"
    );
    let next = slots[row].identity.next.take();
    if let Some(index) = previous {
        slots[index].identity.next = next;
    } else {
        slots[bucket].identity.head = next;
    }
    slots[row].stored.set_serial = None;
}

fn bucket(count: usize, serial: NonZeroU64, hash: &[u8; 64]) -> usize {
    let prefix = u64::from_le_bytes(hash.as_chunks::<8>().0[0]);
    ((prefix ^ serial.get()) % count as u64) as usize
}
