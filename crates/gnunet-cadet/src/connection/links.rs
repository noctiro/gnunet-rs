//! Intrusive links in fixed caller-owned slots.

use core::{mem, num::NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FrameIndex(NonZeroU32);

impl FrameIndex {
    pub(super) fn from_slot(slot: usize) -> Option<Self> {
        let encoded = u32::try_from(slot).ok()?.checked_add(1)?;
        NonZeroU32::new(encoded).map(Self)
    }

    pub(super) const fn slot(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Links {
    pub(super) previous: Option<FrameIndex>,
    pub(super) next: Option<FrameIndex>,
}

impl Links {
    pub(super) const EMPTY: Self = Self {
        previous: None,
        next: None,
    };
}

pub(super) fn insert<T>(
    rows: &mut [T],
    index: FrameIndex,
    adjacent: Links,
    links: impl Fn(&mut T) -> &mut Links,
) {
    if let Some(previous) = adjacent.previous {
        links(&mut rows[previous.slot()]).next = Some(index);
    }
    if let Some(next) = adjacent.next {
        links(&mut rows[next.slot()]).previous = Some(index);
    }
    *links(&mut rows[index.slot()]) = adjacent;
}

pub(super) fn remove<T>(
    rows: &mut [T],
    index: FrameIndex,
    links: impl Fn(&mut T) -> &mut Links,
) -> Links {
    let adjacent = mem::take(links(&mut rows[index.slot()]));
    if let Some(previous) = adjacent.previous {
        links(&mut rows[previous.slot()]).next = adjacent.next;
    }
    if let Some(next) = adjacent.next {
        links(&mut rows[next.slot()]).previous = adjacent.previous;
    }
    adjacent
}

#[derive(Clone, Copy, Default)]
pub(super) struct Queue {
    first: Option<FrameIndex>,
    last: Option<FrameIndex>,
}

impl Queue {
    pub(super) const EMPTY: Self = Self {
        first: None,
        last: None,
    };

    pub(super) const fn first(self) -> Option<FrameIndex> {
        self.first
    }

    pub(super) fn append<T>(
        &mut self,
        rows: &mut [T],
        index: FrameIndex,
        links: impl Fn(&mut T) -> &mut Links,
    ) {
        insert(
            rows,
            index,
            Links {
                previous: self.last,
                next: None,
            },
            links,
        );
        if self.first.is_none() {
            self.first = Some(index);
        }
        self.last = Some(index);
    }

    pub(super) fn remove<T>(
        &mut self,
        rows: &mut [T],
        index: FrameIndex,
        links: impl Fn(&mut T) -> &mut Links,
    ) {
        let adjacent = remove(rows, index, links);
        if adjacent.previous.is_none() {
            debug_assert_eq!(self.first, Some(index));
            self.first = adjacent.next;
        }
        if adjacent.next.is_none() {
            debug_assert_eq!(self.last, Some(index));
            self.last = adjacent.previous;
        }
    }
}
