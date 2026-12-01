//! Two deadline orders share the same stable slots and one native alarm.

use super::super::deadlines::Alarm;
use crate::budget::Targets;
use gnunet_resources::{PackedSlot, try_reserve_bounded};
use gnunet_types::{
    Error as Fault,
    slot_heap::{Cell, Heap},
};
use std::task::Context;

#[derive(Default)]
struct Entry {
    target: Option<Targets>,
    native: Cell,
    canonical: Cell,
}

#[derive(Default)]
pub(super) struct Deadlines {
    entries: Vec<Entry>,
    native: Heap,
    canonical: Heap,
    alarm: Alarm,
}

impl Deadlines {
    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Fault> {
        let additional = slot.after().saturating_sub(self.entries.len());
        try_reserve_bounded(&mut self.entries, limit, additional)
    }

    pub(super) fn attach(&mut self, slot: PackedSlot, target: Option<Targets>) {
        if slot.after() > self.entries.len() {
            self.entries.resize_with(slot.after(), Entry::default);
        }
        self.replace(slot, target);
    }

    pub(super) fn replace(&mut self, slot: PackedSlot, target: Option<Targets>) {
        let offset = slot.offset();
        let old = self.entries[offset].target;
        if old == target {
            return;
        }
        self.entries[offset].target = target;
        if old.map(|target| target.hard) != target.map(|target| target.hard) {
            self.native.update(
                &mut self.entries,
                offset,
                |entry| &mut entry.native,
                |entry, _| entry.target.map(|target| target.hard),
            );
        }
        if old.map(|target| target.until) != target.map(|target| target.until) {
            self.canonical.update(
                &mut self.entries,
                offset,
                |entry| &mut entry.canonical,
                |entry, _| entry.target.map(|target| target.until),
            );
        }
    }

    pub(super) fn remove(&mut self, slot: PackedSlot, extent: usize) {
        self.replace(slot, None);
        self.entries.truncate(extent);
    }

    pub(super) fn native_expired(&mut self, cx: &mut Context<'_>) -> Option<PackedSlot> {
        let first = self.native.first(&self.entries, |entry| &entry.native);
        let at = first.and_then(|offset| self.entries[offset].target.map(|target| target.hard));
        self.alarm.poll(cx, at)?;
        first.and_then(PackedSlot::from_offset)
    }

    pub(super) fn canonical_expired(&self, now: u64) -> Option<PackedSlot> {
        let offset = self
            .canonical
            .first(&self.entries, |entry| &entry.canonical)?;
        if self.entries[offset].target?.until > now {
            return None;
        }
        PackedSlot::from_offset(offset)
    }
}
