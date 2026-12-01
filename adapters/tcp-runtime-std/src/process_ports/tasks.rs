//! The one admitted disk write and the live tasks whose disk work has settled.
use super::MAXIMUM_ENTRIES;
use crate::epoch::ReplayPermit;
use gnunet_tcp_communicator_host::history::ReplayTask;
use gnunet_tcp_replay_host::{Floor, Ledger, Submission, Token};
use gnunet_types::Error;
use std::collections::HashMap;

pub(super) enum Status {
    Floor(Floor),
    Ready(ReplayPermit),
    // No reusable permit. Retain the source until its original task retires.
    Spent,
}

pub(super) struct Settled {
    task: ReplayTask,
    pub(super) value: u64,
    pub(super) status: Status,
}

pub(super) struct Publication {
    pub(super) task: ReplayTask,
    pub(super) value: u64,
    token: Token,
    retiring: bool,
}

impl Publication {
    pub(super) fn matches_floor(&self, floor: &Floor) -> bool {
        floor.peer() == self.task.peer()
            && floor.kind() == self.task.kind()
            && floor.stamp() == self.value
    }

    pub(super) fn retiring(&self) -> bool {
        self.retiring
    }
}

pub(super) struct Tasks {
    settled: HashMap<u32, Settled>,
    // Ledger accepts only one new snapshot at a time. Own its original task
    // here until the exact token settles, even after cancellation.
    publication: Option<Publication>,
    // The caller can drain a retirement before requesting another one. A scan
    // that performed no disk work does not need a task-table allocation to retire.
    retired: Option<ReplayTask>,
    limit: usize,
}

impl Tasks {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 || limit > MAXIMUM_ENTRIES {
            return Err(Error::Capacity);
        }
        Ok(Self {
            settled: HashMap::new(),
            publication: None,
            retired: None,
            limit,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.settled.is_empty() && self.publication.is_none() && self.retired.is_none()
    }

    fn len(&self) -> usize {
        self.settled.len()
            + usize::from(self.has_publication())
            + usize::from(self.retired.is_some())
    }

    pub(super) fn has_publication(&self) -> bool {
        self.publication.is_some()
    }

    pub(super) fn publication(&self, task: &ReplayTask) -> Result<Option<&Publication>, Error> {
        self.publication
            .as_ref()
            .filter(|p| p.task.scan() == task.scan())
            .map(|p| {
                if p.task == *task {
                    Ok(p)
                } else {
                    Err(Error::Stale)
                }
            })
            .transpose()
    }

    pub(super) fn settled_mut(&mut self, task: &ReplayTask) -> Result<Option<&mut Settled>, Error> {
        self.settled
            .get_mut(&task.scan())
            .map(|saved| {
                if saved.task == *task {
                    Ok(saved)
                } else {
                    Err(Error::Stale)
                }
            })
            .transpose()
    }

    pub(super) fn has_retired(&self, task: &ReplayTask) -> Result<bool, Error> {
        match &self.retired {
            Some(known) if known.scan() == task.scan() => {
                if *known == *task {
                    Ok(true)
                } else {
                    Err(Error::Stale)
                }
            }
            _ => Ok(false),
        }
    }

    pub(super) fn reserve_submission(&mut self, task: &ReplayTask) -> Result<(), Error> {
        debug_assert!(!self.has_publication());
        if self.len() == self.limit && !self.settled.contains_key(&task.scan()) {
            return Err(Error::Capacity);
        }
        // Reserve before queuing disk IO. While this write is in flight other
        // tasks can leave the table, but cannot insert a different floor.
        self.settled.try_reserve(1).map_err(|_| Error::Capacity)
    }

    pub(super) fn submit(&mut self, original: &ReplayTask, value: u64, submission: Submission) {
        let task = self
            .settled
            .remove(&original.scan())
            .map_or_else(|| original.clone(), |saved| saved.task);
        match submission {
            Submission::Known(floor) => self.record(task, value, Status::Floor(floor)),
            Submission::Queued(token) => {
                debug_assert!(!self.has_publication());
                self.publication = Some(Publication {
                    task,
                    value,
                    token,
                    retiring: false,
                });
            }
        }
    }

    fn record(&mut self, task: ReplayTask, value: u64, status: Status) {
        debug_assert!(self.settled.len() < self.settled.capacity());
        let previous = self.settled.insert(
            task.scan(),
            Settled {
                task,
                value,
                status,
            },
        );
        debug_assert!(previous.is_none());
    }

    pub(super) fn take_publication(&mut self, token: &Token) -> Option<Publication> {
        if self
            .publication
            .as_ref()
            .is_some_and(|pending| pending.token == *token)
        {
            self.publication.take()
        } else {
            None
        }
    }

    pub(super) fn complete(&mut self, write: Publication, status: Status) {
        if write.retiring {
            debug_assert!(self.retired.is_none());
            self.retired = Some(write.task);
        } else {
            self.record(write.task, write.value, status);
        }
    }

    pub(super) fn retire(&mut self, task: &ReplayTask, ledger: &mut Ledger) -> Result<(), Error> {
        if self.has_retired(task)? {
            return Ok(());
        }
        if let Some(write) = &mut self.publication
            && write.task.scan() == task.scan()
        {
            if write.task != *task {
                return Err(Error::Stale);
            }
            if !write.retiring {
                ledger.cancel(&write.token)?;
                write.retiring = true;
            }
            return Ok(());
        }
        if self.retired.is_some() {
            return Err(Error::WouldBlock);
        }
        let known = self.settled_mut(task)?.is_some();
        if !known && self.len() >= self.limit {
            return Err(Error::WouldBlock);
        }
        self.retired = Some(
            self.settled
                .remove(&task.scan())
                .map_or_else(|| task.clone(), |saved| saved.task),
        );
        Ok(())
    }

    pub(super) fn take_retired(&mut self) -> Option<ReplayTask> {
        self.retired.take()
    }

    pub(super) fn begin_shutdown(&mut self, mut observe: impl FnMut(ReplayTask)) {
        if let Some(task) = self.take_retired() {
            observe(task);
        }
        for saved in std::mem::take(&mut self.settled).into_values() {
            observe(saved.task);
        }
        if let Some(write) = &mut self.publication {
            write.retiring = true;
        }
    }

    // Only after the actual ledger result channel has ended. An unmatched
    // publication cannot issue a permit or give evidence of a clean shutdown.
    pub(super) fn end_without_receipt(&mut self) -> bool {
        if let Some(write) = self.publication.take() {
            self.complete(write, Status::Spent);
            true
        } else {
            false
        }
    }
}
