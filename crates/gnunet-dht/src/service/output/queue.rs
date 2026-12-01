//! Bounded FIFO of local output groups and its preflight boundary.

use super::{Credit, Output};
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;

pub(in crate::service) struct Queue<'id> {
    rows: VecDeque<Output<'id>>,
    limit: Credit,
    used: Credit,
}

impl<'id> Queue<'id> {
    pub(in crate::service) fn new(frames: usize, bytes: usize) -> Result<Self, Error> {
        validate_array_capacity::<Output<'id>>(frames)?;
        Ok(Self {
            rows: VecDeque::new(),
            limit: Credit { frames, bytes },
            used: Credit::default(),
        })
    }

    pub(in crate::service) fn used(&self) -> Credit {
        self.used
    }

    fn remaining(&self) -> Credit {
        Credit {
            frames: self.limit.frames - self.used.frames,
            bytes: self.limit.bytes - self.used.bytes,
        }
    }

    pub(in crate::service) fn credit(&self, stage: &Stage<'id>) -> Credit {
        let remaining = self.remaining();
        Credit {
            frames: remaining.frames - stage.charge.frames,
            bytes: remaining.bytes - stage.charge.bytes,
        }
    }

    pub(in crate::service) fn prepare(
        &mut self,
        stage: Stage<'id>,
    ) -> Result<Prepared<'_, 'id>, Error> {
        let remaining = self.remaining();
        if stage.charge.frames > remaining.frames || stage.charge.bytes > remaining.bytes {
            return Err(Error::Capacity);
        }
        // One group can serve several original recipients. Reserve physical
        // rows, while the wire quota continues to count each recipient.
        let rows = usize::from(stage.first.is_some()) + stage.rest.len();
        try_reserve_bounded_deque(&mut self.rows, self.limit.frames, rows)?;
        Ok(Prepared { queue: self, stage })
    }

    pub(in crate::service) fn take(&mut self) -> Option<Output<'id>> {
        let output = self.rows.pop_front()?;
        let charge = output.charge();
        self.used.frames -= charge.frames;
        self.used.bytes -= charge.bytes;
        reclaim_sparse_deque(&mut self.rows);
        Some(output)
    }

    pub(in crate::service) fn retain(&mut self, mut keep: impl FnMut(&mut Output<'id>) -> bool) {
        let mut used = Credit::default();
        self.rows.retain_mut(|output| {
            if !keep(output) {
                return false;
            }
            let charge = output.charge();
            used.frames += charge.frames;
            used.bytes += charge.bytes;
            true
        });
        self.used = used;
        reclaim_sparse_deque(&mut self.rows);
    }

    pub(in crate::service) fn clear(&mut self) {
        self.rows = VecDeque::new();
        self.used = Credit::default();
    }
}

/// An operation's uncommitted original destinations and wire charges.
#[derive(Default)]
pub(in crate::service) struct Stage<'id> {
    first: Option<Output<'id>>,
    rest: Vec<Output<'id>>,
    charge: Credit,
}

impl<'id> Stage<'id> {
    pub(in crate::service) fn reserve(&mut self) -> Result<(), Error> {
        if self.first.is_some() {
            self.rest.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    pub(in crate::service) fn push(&mut self, output: Output<'id>) {
        let charge = output.charge();
        self.charge.frames += charge.frames;
        self.charge.bytes += charge.bytes;
        if self.first.is_none() {
            self.first = Some(output);
        } else {
            self.rest.push(output);
        }
    }
}

/// Own the staged groups and the queue reservation until commit or drop.
pub(in crate::service) struct Prepared<'queue, 'id> {
    queue: &'queue mut Queue<'id>,
    stage: Stage<'id>,
}

impl Prepared<'_, '_> {
    pub(in crate::service) fn commit(self) {
        self.queue.used.frames += self.stage.charge.frames;
        self.queue.used.bytes += self.stage.charge.bytes;
        self.queue
            .rows
            .extend(self.stage.first.into_iter().chain(self.stage.rest));
    }
}
