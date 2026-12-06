//! Bounded in-memory replay history for the communicator tests.

use gnunet_eddsa::EddsaPublicKey;
use gnunet_tcp_communicator_core::session::ReplayKind;
use gnunet_tcp_communicator_host::history::{HistoryProgress, ReplayHistory, ReplayTask};
use gnunet_types::Error;
use std::task::{Context, Poll};

const MAXIMUM: usize = 4096;
pub struct MemoryHistory<G = fn(u32) -> Result<(), Error>> {
    rows: Vec<(EddsaPublicKey, ReplayKind, u64)>,
    prepared: Vec<ReplayTask>,
    admitted: Vec<ReplayTask>,
    retired: Vec<ReplayTask>,
    retire_gate: G,
    failed: bool,
}
impl MemoryHistory {
    pub fn new() -> Result<Self, Error> {
        Self::with_retirement(|_| Ok(()))
    }
}

impl<G> MemoryHistory<G> {
    pub fn with_retirement(retire_gate: G) -> Result<Self, Error> {
        let mut rows = Vec::new();
        let mut prepared = Vec::new();
        let mut admitted = Vec::new();
        let mut retired = Vec::new();
        rows.try_reserve_exact(MAXIMUM)
            .map_err(|_| Error::Capacity)?;
        prepared
            .try_reserve_exact(MAXIMUM)
            .map_err(|_| Error::Capacity)?;
        admitted
            .try_reserve_exact(MAXIMUM)
            .map_err(|_| Error::Capacity)?;
        retired
            .try_reserve_exact(MAXIMUM)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            rows,
            prepared,
            admitted,
            retired,
            retire_gate,
            failed: false,
        })
    }
}
impl<G: FnMut(u32) -> Result<(), Error>> ReplayHistory for MemoryHistory<G> {
    fn local_floor(&mut self, task: &ReplayTask) -> Result<Option<u64>, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        Ok(self
            .rows
            .iter()
            .find(|r| r.0 == task.peer() && r.1 == task.kind())
            .map(|r| r.2))
    }
    fn poll_store(
        &mut self,
        _cx: &mut Context<'_>,
        task: &ReplayTask,
        value: u64,
    ) -> Poll<Result<(), Error>> {
        if self.failed || value < task.stamp() {
            return Poll::Ready(Err(Error::Stale));
        }
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|r| r.0 == task.peer() && r.1 == task.kind())
        {
            if row.2 > value {
                return Poll::Ready(Err(Error::Stale));
            }
            row.2 = value;
        } else {
            if self.rows.len() == MAXIMUM {
                return Poll::Ready(Err(Error::Capacity));
            }
            self.rows.push((task.peer(), task.kind(), value));
        }
        if !self.prepared.contains(task) {
            if self.prepared.len() == MAXIMUM {
                return Poll::Ready(Err(Error::Capacity));
            }
            self.prepared.push(task.clone());
        }
        Poll::Ready(Ok(()))
    }
    fn store_admitted(&mut self, task: &ReplayTask, _value: u64) {
        if let Some(i) = self.prepared.iter().position(|t| t == task) {
            self.prepared.swap_remove(i);
            if self.admitted.len() == MAXIMUM {
                self.failed = true;
            } else {
                self.admitted.push(task.clone());
            }
        } else {
            self.failed = true;
        }
    }
    fn retire_history(&mut self, task: &ReplayTask) -> Result<(), Error> {
        if self.retired.contains(task) {
            return Ok(());
        }
        if self.retired.len() == MAXIMUM {
            return Err(Error::WouldBlock);
        }
        (self.retire_gate)(task.scan())?;
        if let Some(i) = self.prepared.iter().position(|t| t == task) {
            self.prepared.swap_remove(i);
        }
        if let Some(i) = self.admitted.iter().position(|t| t == task) {
            self.admitted.swap_remove(i);
        }
        self.retired.push(task.clone());
        Ok(())
    }
    fn poll_history(&mut self, _cx: &mut Context<'_>) -> Poll<Result<HistoryProgress, Error>> {
        if self.failed {
            return Poll::Ready(Err(Error::Stale));
        }
        match self.retired.pop() {
            Some(task) => Poll::Ready(Ok(HistoryProgress::Retired {
                task,
                uncertain: false,
            })),
            None => Poll::Pending,
        }
    }
}
