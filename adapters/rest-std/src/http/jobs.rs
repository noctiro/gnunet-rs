use super::Report;
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::Error;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

struct Job<'a> {
    future: Pin<Box<dyn Future<Output = Report> + 'a>>,
    wake: Waker,
}

/// Owns each original future and its readiness registration together.
pub(super) struct Jobs<'a> {
    rows: PackedSlots<Job<'a>>,
    ready: ReadySlots,
}

impl<'a> Jobs<'a> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn insert(
        &mut self,
        future: impl Future<Output = Report> + 'a,
    ) -> Result<(), Error> {
        let entry = self.rows.reserve_entry()?;
        let offset = entry.slot().offset();
        self.ready.reserve(offset)?;
        let wake = self.ready.install(offset)?;
        entry.insert(Job {
            future: Box::pin(future),
            wake,
        });
        Ok(())
    }

    pub(super) fn begin(&self, owner: &Waker) {
        if !self.rows.is_empty() {
            self.ready.begin(owner);
        }
    }

    pub(super) fn next_completed(&mut self) -> Option<Report> {
        while !self.rows.is_empty()
            && let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset)
        {
            let Some(job) = self.rows.get_mut(slot) else {
                continue;
            };
            if let Poll::Ready(report) = job
                .future
                .as_mut()
                .poll(&mut Context::from_waker(&job.wake))
            {
                self.ready.remove(slot.offset());
                drop(self.rows.remove_retaining_initial_capacity(slot));
                self.rows.reclaim_sparse_capacity();
                return Some(report);
            }
        }
        None
    }

    pub(super) fn has_ready(&self) -> bool {
        !self.rows.is_empty() && self.ready.is_pending()
    }

    pub(super) fn close_all(&mut self) -> usize {
        let count = self.rows.len();
        self.ready.clear();
        self.rows.clear();
        count
    }
}
