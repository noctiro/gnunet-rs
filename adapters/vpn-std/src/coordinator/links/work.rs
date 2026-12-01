//! One FIFO membership per flow; native work waits without scanning ready rows.

use super::Link;
use std::{mem, num::NonZeroU32};

type Row = Option<NonZeroU32>;

fn key(row: usize) -> Row {
    NonZeroU32::new((row + 1) as u32)
}

fn index(key: NonZeroU32) -> usize {
    key.get() as usize - 1
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::coordinator) enum Work {
    Review,
    Transmit,
    Retire,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Membership {
    queue: Option<Work>,
    previous: Row,
    next: Row,
}

impl Membership {
    pub(super) fn is_queued_for(self, work: Work) -> bool {
        self.queue == Some(work)
    }
}

#[derive(Default)]
struct Queue {
    first: Row,
    last: Row,
}

#[derive(Default)]
pub(super) struct WorkQueues([Queue; 3]);

impl WorkQueues {
    pub(super) fn contains_work(&self, queue: Work) -> bool {
        self.0[queue as usize].first.is_some()
    }

    pub(super) fn schedule(&mut self, rows: &mut [Link<'_, '_>], row: usize, queue: Work) {
        if rows[row].work.queue == Some(queue) {
            return;
        }
        self.remove(rows, row);
        let queue_ends = &mut self.0[queue as usize];
        rows[row].work = Membership {
            queue: Some(queue),
            previous: queue_ends.last,
            next: None,
        };
        if let Some(last) = queue_ends.last {
            rows[index(last)].work.next = key(row);
        } else {
            queue_ends.first = key(row);
        }
        queue_ends.last = key(row);
    }

    pub(super) fn take(&mut self, rows: &mut [Link<'_, '_>], queue: Work) -> Option<usize> {
        let row = index(self.0[queue as usize].first?);
        self.remove(rows, row);
        Some(row)
    }

    pub(super) fn remove(&mut self, rows: &mut [Link<'_, '_>], row: usize) {
        let member = mem::take(&mut rows[row].work);
        self.relink(rows, member, member.previous, member.next);
    }

    pub(super) fn moved(&mut self, rows: &mut [Link<'_, '_>], row: usize) {
        self.relink(rows, rows[row].work, key(row), key(row));
    }

    fn relink(&mut self, rows: &mut [Link<'_, '_>], member: Membership, back: Row, forward: Row) {
        let Some(queue) = member.queue else { return };
        let queue_ends = &mut self.0[queue as usize];
        if let Some(previous) = member.previous {
            rows[index(previous)].work.next = forward;
        } else {
            queue_ends.first = forward;
        }
        if let Some(next) = member.next {
            rows[index(next)].work.previous = back;
        } else {
            queue_ends.last = back;
        }
    }
}
