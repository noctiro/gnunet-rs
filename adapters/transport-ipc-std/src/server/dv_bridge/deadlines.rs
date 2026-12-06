//! Native deadlines owned by their original physical connection.
use super::{ClientId, DvRetirementWork, Engine, Error, Instant, SendId, dv};
use std::collections::VecDeque;

const IDLE_CAPACITY: usize = 4;

#[derive(PartialEq, Eq)]
pub(in crate::server) enum Debt {
    Single(SendId),
    Transfer(dv::TransferId),
}

impl Debt {
    pub(super) fn owner<'a>(&self, engine: &'a Engine) -> Result<&'a ClientId, Error> {
        match self {
            Self::Single(id) => engine.dv_send_owner(id),
            Self::Transfer(id) => engine.dv_transfer_owner(id),
        }
    }

    fn pending(&self, engine: &Engine) -> bool {
        match self {
            Self::Single(id) => engine.dv_send_state(id).is_ok_and(|s| s.packet.is_none()),
            Self::Transfer(id) => engine
                .dv_transfer_completion(id)
                .is_ok_and(|outcome| outcome.is_none()),
        }
    }

    pub(in crate::server) fn work(&self, engine: &Engine) -> Result<DvRetirementWork, Error> {
        Ok(match self {
            Self::Single(id) => DvRetirementWork::Packet {
                id: id.clone(),
                state: engine.dv_send_state(id)?,
            },
            Self::Transfer(id) => DvRetirementWork::Transfer {
                id: id.clone(),
                state: engine.dv_transfer_state(id)?,
            },
        })
    }
}

struct Row {
    hard: Instant,
    debt: Debt,
}

#[derive(Default)]
pub(in crate::server) struct Deadlines(VecDeque<Row>);

impl Deadlines {
    pub(in crate::server) fn reserve(&mut self) -> Result<(), Error> {
        self.0.try_reserve(1).map_err(|_| Error::Capacity)
    }

    pub(in crate::server) fn push(&mut self, debt: Debt, hard: Instant) {
        debug_assert!(self.0.len() < self.0.capacity());
        let row = Row { hard, debt };
        if self.0.back().is_none_or(|tail| tail.hard <= hard) {
            self.0.push_back(row);
        } else {
            let index = self.0.partition_point(|entry| entry.hard <= hard);
            self.0.insert(index, row);
        }
    }

    pub(in crate::server) fn remove(&mut self, debt: &Debt) {
        if let Some(index) = self.0.iter().position(|entry| entry.debt == *debt) {
            drop(self.0.remove(index));
            self.release_idle_storage();
        }
    }

    pub(in crate::server) fn first_target(&self) -> Option<Instant> {
        self.0.front().map(|row| row.hard)
    }

    pub(in crate::server) fn first_pending(&mut self, engine: &Engine) -> Option<(Instant, &Debt)> {
        // Terminal Engine facts cannot reopen this same branded send or Job.
        // Inactive heads can be retired here even before the caller takes them.
        while self
            .0
            .front()
            .is_some_and(|entry| !entry.debt.pending(engine))
        {
            drop(self.0.pop_front());
        }
        self.release_idle_storage();
        self.0.front().map(|entry| (entry.hard, &entry.debt))
    }

    fn release_idle_storage(&mut self) {
        // Retain the first allocation for a connection's usual small bursts.
        if self.0.is_empty() && self.0.capacity() > IDLE_CAPACITY {
            self.0 = VecDeque::new();
        }
    }
}
