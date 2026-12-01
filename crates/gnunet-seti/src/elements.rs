//! Shared elements, with separate indexes for identity, live rows, and capacity.

mod directory;
mod live;
mod order;

use crate::{
    Element, Reference, ResultMode,
    membership::{Membership, Selection},
    payload::Payload,
    xor,
};
use core::num::{NonZeroU32, NonZeroU64};
use gnunet_types::Error;
use order::CapacityOrder;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
struct Row(NonZeroU32);

impl Row {
    const FIRST: Self = Self(NonZeroU32::MIN);

    fn at(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }

    const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

struct StoredElement {
    // Released sets cannot match a new set that reuses their slot.
    set_serial: Option<NonZeroU64>,
    branches: live::Branches,
    references: u32,
    element_type: u16,
    // Zero means no membership in a live set. Snapshots can still own this row.
    height: u8,
    hash: [u8; 64],
}

impl StoredElement {
    const EMPTY: Self = Self {
        set_serial: None,
        branches: [None; 2],
        references: 0,
        element_type: 0,
        height: 0,
        hash: [0; 64],
    };

    const fn is_live(&self) -> bool {
        self.height != 0
    }

    fn retained(&self) -> Result<&Self, Error> {
        self.set_serial.map(|_| self).ok_or(Error::StaleGeneration)
    }
}

#[derive(Clone, Copy)]
pub(super) struct SetState {
    serial: NonZeroU64,
    pub(super) client: Reference,
    rows: live::Rows,
}

impl SetState {
    pub(super) fn new(serial: u64, client: Reference) -> Result<Self, Error> {
        Ok(Self {
            serial: NonZeroU64::new(serial).ok_or(Error::InvalidInput)?,
            client,
            rows: live::Rows::EMPTY,
        })
    }

    pub(super) const fn serial(&self) -> u64 {
        self.serial.get()
    }
}

/// Caller-owned logical-set metadata row.
#[derive(Clone, Copy, Default)]
pub struct SetSlot {
    pub(super) state: Option<SetState>,
}

impl SetSlot {
    /// Empty row.
    #[must_use]
    pub const fn new() -> Self {
        Self { state: None }
    }
}

/// One shared element and its backing, retained while any snapshot refers to it.
pub struct ElementSlot<'a> {
    bytes: Payload<'a>,
    stored: StoredElement,
    identity: directory::Cell,
    order: order::Cell,
}

impl<'a> ElementSlot<'a> {
    /// One unused payload slab.
    #[must_use]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self::with_payload(Payload::borrowed(bytes))
    }

    /// One element slot that allocates its exact payload on admission.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn with_limit(limit: usize) -> Self {
        Self::with_payload(Payload::limited(limit))
    }

    const fn with_payload(bytes: Payload<'a>) -> Self {
        Self {
            bytes,
            stored: StoredElement::EMPTY,
            identity: directory::Cell::EMPTY,
            order: order::Cell::EMPTY,
        }
    }

    fn view(&self, stored: &StoredElement) -> Element<'_> {
        Element {
            element_type: stored.element_type,
            data: self.bytes.as_slice(),
        }
    }

    fn verified(&self, element: Element<'_>) -> Result<&StoredElement, Error> {
        let stored = self.stored.retained()?;
        if self.view(stored) != element {
            return Err(Error::Conflict);
        }
        Ok(stored)
    }
}

pub(super) struct SnapshotSummary {
    pub(super) count: u32,
    pub(super) xor: [u8; 64],
}

impl SnapshotSummary {
    fn retain(&mut self, stored: &mut StoredElement) {
        stored.references += 1;
        self.count += 1;
        xor(&mut self.xor, &stored.hash);
    }
}

pub(super) struct ElementTable<'store, 'bytes> {
    slots: &'store mut [ElementSlot<'bytes>],
    order: CapacityOrder,
}

impl<'store, 'bytes> ElementTable<'store, 'bytes> {
    pub(super) fn new(slots: &'store mut [ElementSlot<'bytes>]) -> Result<Self, Error> {
        let count = u32::try_from(slots.len()).map_err(|_| Error::InvalidInput)?;
        if slots.iter().any(|slot| slot.stored.set_serial.is_some()) {
            return Err(Error::InvalidInput);
        }
        let order = CapacityOrder::new(slots, count);
        Ok(Self { slots, order })
    }

    pub(super) fn live(&self, set: &SetState) -> impl Iterator<Item = Element<'_>> {
        let mut cursor = set.rows.cursor(self.slots);
        core::iter::from_fn(move || {
            let slot = &self.slots[cursor.next(self.slots)?];
            Some(slot.view(&slot.stored))
        })
    }

    pub(super) fn get(&self, row: usize) -> Result<Element<'_>, Error> {
        let slot = self.slots.get(row).ok_or(Error::StaleGeneration)?;
        let stored = slot.stored.retained()?;
        Ok(slot.view(stored))
    }

    pub(super) fn hash(&self, row: usize) -> Result<&[u8; 64], Error> {
        let slot = self.slots.get(row).ok_or(Error::StaleGeneration)?;
        Ok(&slot.stored.retained()?.hash)
    }

    pub(super) fn add(
        &mut self,
        set: &mut SetState,
        element: Element<'_>,
        hash: [u8; 64],
    ) -> Result<bool, Error> {
        let existing = directory::find(self.slots, set.serial, &hash);
        if let Some(row) = existing
            && self.slots[row].verified(element)?.is_live()
        {
            return Ok(false);
        }
        let row = if let Some(row) = existing {
            row
        } else {
            let vacancy = self
                .order
                .first(self.slots, element.data.len())
                .ok_or(Error::Capacity)?;
            let row = vacancy.row;
            self.slots[row]
                .bytes
                .append(element.data, element.data.len())?;
            directory::insert(self.slots, row, set.serial, element.element_type, hash);
            self.order.occupy(self.slots, vacancy);
            row
        };
        set.rows.insert(self.slots, row);
        Ok(true)
    }

    pub(super) fn remove(
        &mut self,
        set: &mut SetState,
        element: Element<'_>,
        hash: &[u8; 64],
    ) -> Result<bool, Error> {
        let Some(row) = directory::find(self.slots, set.serial, hash) else {
            return Ok(false);
        };
        if !self.slots[row].stored.is_live() {
            return Ok(false);
        }
        self.slots[row].verified(element)?;
        set.rows.remove(self.slots, row);
        self.reclaim(row);
        Ok(true)
    }

    pub(super) fn release_set(&mut self, set: &mut SetState) {
        let mut rows = core::mem::take(&mut set.rows).cursor(self.slots);
        // The cursor reads a node's right branch before that node is unlinked.
        while let Some(row) = rows.next(self.slots) {
            live::unlink(self.slots, row);
            self.reclaim(row);
        }
    }

    fn reclaim(&mut self, row: usize) {
        let stored = &self.slots[row].stored;
        if !stored.is_live() && stored.references == 0 {
            directory::remove(self.slots, row);
            self.slots[row].bytes.clear();
            self.order.release(self.slots, row);
        }
    }

    pub(super) fn snapshot(
        &mut self,
        set: &SetState,
        membership: &mut Membership<'_>,
        mode: ResultMode,
    ) -> Result<SnapshotSummary, Error> {
        let mut summary = SnapshotSummary {
            count: 0,
            xor: [0; 64],
        };
        match set.rows.cursor(self.slots) {
            live::Cursor::Contiguous(rows) => {
                let first = rows.start;
                let selected = Selection::contiguous(rows.clone());
                let slots = &mut self.slots[rows];
                if slots.iter().any(|slot| slot.stored.references == u32::MAX) {
                    return Err(Error::Overflow);
                }
                let rows = slots.iter_mut().enumerate().map(|(offset, slot)| {
                    summary.retain(&mut slot.stored);
                    first + offset
                });
                membership.capture(selected, mode, rows)?;
            }
            live::Cursor::Tree(mut rows) => {
                let mut selected = Selection::default();
                let mut inspect = rows.clone();
                while let Some(row) = inspect.next(self.slots) {
                    if self.slots[row.index()].stored.references == u32::MAX {
                        return Err(Error::Overflow);
                    }
                    selected.include(row.index());
                }
                let rows = core::iter::from_fn(|| {
                    let row = rows.next(self.slots)?.index();
                    summary.retain(&mut self.slots[row].stored);
                    Some(row)
                });
                membership.capture(selected, mode, rows)?;
            }
        }
        Ok(summary)
    }

    pub(super) fn retire_snapshot(&mut self, membership: &Membership<'_>) -> Result<(), Error> {
        for row in membership.members() {
            let stored = &mut self.slots[row].stored;
            stored.references = stored
                .references
                .checked_sub(1)
                .ok_or(Error::StaleGeneration)?;
            self.reclaim(row);
        }
        Ok(())
    }
}
