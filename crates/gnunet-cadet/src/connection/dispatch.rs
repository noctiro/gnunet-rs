//! Queued and physically active output for one original CORE neighbor.

use super::{
    frames::{FrameSlot, FrameType},
    links::{FrameIndex, Queue},
};

#[derive(Clone, Copy, Default)]
pub(super) struct Output {
    control: Queue,
    encrypted: Queue,
    active: Option<FrameIndex>,
    credit: bool,
}

impl Output {
    pub(super) const EMPTY: Self = Self {
        control: Queue::EMPTY,
        encrypted: Queue::EMPTY,
        active: None,
        credit: false,
    };

    pub(super) const fn observed_ready(&self) -> bool {
        self.credit
    }

    pub(super) fn observe(&mut self, available: bool) {
        self.credit = available;
    }

    // An observed credit cannot be used until the original write settles.
    pub(super) const fn can_start(&self) -> bool {
        self.active.is_none() && self.credit
    }

    pub(super) fn eligible(&self) -> Option<FrameIndex> {
        if self.can_start() {
            self.first_queued()
        } else {
            None
        }
    }

    pub(super) fn first_queued(&self) -> Option<FrameIndex> {
        self.control.first().or(self.encrypted.first())
    }

    pub(super) const fn active(&self) -> Option<FrameIndex> {
        self.active
    }

    fn queue(&mut self, kind: FrameType) -> &mut Queue {
        if kind.encrypted() {
            &mut self.encrypted
        } else {
            &mut self.control
        }
    }

    pub(super) fn enqueue(
        &mut self,
        frames: &mut [FrameSlot<'_>],
        index: FrameIndex,
        kind: FrameType,
    ) {
        self.queue(kind)
            .append(frames, index, FrameSlot::queue_links);
    }

    pub(super) fn dequeue(
        &mut self,
        frames: &mut [FrameSlot<'_>],
        index: FrameIndex,
        kind: FrameType,
    ) {
        self.queue(kind)
            .remove(frames, index, FrameSlot::queue_links);
    }

    pub(super) fn start(
        &mut self,
        frames: &mut [FrameSlot<'_>],
        index: FrameIndex,
        kind: FrameType,
    ) {
        debug_assert!(self.can_start());
        self.dequeue(frames, index, kind);
        self.credit = false;
        self.active = Some(index);
    }

    pub(super) fn finish(&mut self, index: FrameIndex) {
        debug_assert_eq!(self.active, Some(index));
        self.active = None;
    }
}
