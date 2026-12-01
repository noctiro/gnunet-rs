//! Ordered channel membership for one accepted MQ generation.

use super::{ChannelRecord, ChannelSlot};
use core::{iter, num::NonZeroU32};
use gnunet_types::Error;

type Row = NonZeroU32;
type Link = Option<Row>;

fn index(row: Row) -> usize {
    row.get() as usize - 1
}

#[derive(Clone, Copy, Default)]
pub(super) struct Links {
    previous: Link,
    next: Link,
}

impl Links {
    pub(super) const fn new() -> Self {
        Self {
            previous: None,
            next: None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Membership {
    first: Link,
    last: Link,
}

impl Membership {
    pub(super) fn rows(
        self,
        slots: &[ChannelSlot],
    ) -> impl Iterator<Item = (usize, &ChannelRecord)> + Clone {
        iter::successors(self.first, |row| slots[index(*row)].links.next)
            .map(index)
            .filter_map(|index| Some((index, slots[index].record()?)))
    }

    pub(super) fn link(&mut self, slots: &mut [ChannelSlot], slot: usize) -> Result<(), Error> {
        let row = u32::try_from(slot + 1)
            .ok()
            .and_then(Row::new)
            .ok_or(Error::Capacity)?;
        // Keep the original slot order for control priority and credit rotation,
        // including when a channel reuses a hole in another MQ's old range.
        let mut previous = self.last.filter(|tail| index(*tail) < slot);
        let mut next = if previous.is_some() { None } else { self.first };
        while let Some(cursor) = next
            && index(cursor) < slot
        {
            previous = Some(cursor);
            next = slots[index(cursor)].links.next;
        }
        slots[slot].links = Links { previous, next };
        if let Some(previous) = previous {
            slots[index(previous)].links.next = Some(row);
        } else {
            self.first = Some(row);
        }
        if let Some(next) = next {
            slots[index(next)].links.previous = Some(row);
        } else {
            self.last = Some(row);
        }
        Ok(())
    }

    pub(super) fn unlink(&mut self, slots: &mut [ChannelSlot], slot: usize) {
        let Links { previous, next } = slots[slot].links;
        if let Some(previous) = previous {
            slots[index(previous)].links.next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            slots[index(next)].links.previous = previous;
        } else {
            self.last = previous;
        }
    }
}
