//! Direct transfer ownership and completion across the common Job and native chunks.
use super::{
    Coverage, DirectQueue, Job, PacketOutcome, SendState, Source, Span, TransferId,
    TransferOutcome, TransferState, slots,
};
use alloc::collections::VecDeque;
use core::ops::{Index, IndexMut};
use gnunet_types::Error;

pub(super) struct Transfer {
    pub(super) id: TransferId,
    pub(super) queue: DirectQueue,
    pub(super) written: Coverage,
    pub(super) flow_exempt: bool,
    job: JobState,
    queued: bool,
    exposed: bool,
    packet_observed: bool,
    outcome: Option<TransferOutcome>,
    live_chunks: usize,
}

enum JobState {
    Pending,
    Finished,
    Retired,
}

impl Transfer {
    pub(super) fn new(job: &Job, source: &Source, queue: &DirectQueue, written: Coverage) -> Self {
        debug_assert!(job.traffic.is_transfer());
        Self {
            id: TransferId {
                source: source.clone(),
                job: job.id,
            },
            queue: queue.clone(),
            written,
            flow_exempt: job.traffic.bypasses_flow(),
            job: JobState::Pending,
            queued: false,
            exposed: false,
            packet_observed: false,
            outcome: None,
            live_chunks: 0,
        }
    }

    pub(super) fn state(&self) -> TransferState {
        TransferState {
            queued: self.queued,
            exposed: self.exposed,
            outcome: self.outcome,
            job_pending: matches!(self.job, JobState::Pending),
        }
    }

    pub(super) fn note_queued(&mut self) {
        self.queued = true;
    }

    pub(super) fn note_exposed(&mut self) {
        self.exposed = true;
    }

    pub(super) const fn live_chunks(&self) -> usize {
        self.live_chunks
    }

    pub(super) fn completion(&self) -> Option<TransferOutcome> {
        if matches!(self.job, JobState::Pending) || self.live_chunks != 0 {
            None
        } else {
            self.outcome
        }
    }

    pub(super) fn finish_job(&mut self) {
        self.job = JobState::Finished;
    }

    pub(super) fn retire_job(&mut self) {
        self.job = JobState::Retired;
        self.settle_retired();
    }

    pub(super) fn prepare_chunk(&self, span: Span) -> Result<Option<Coverage>, Error> {
        if self.outcome.is_none() {
            self.written.prepare_span(span)
        } else {
            Ok(None)
        }
    }

    pub(super) fn stage_chunk(&mut self, upgrade: Option<Coverage>) {
        if let Some(coverage) = upgrade {
            self.written = coverage;
        }
        self.live_chunks += 1;
    }

    pub(super) fn finish_chunk(&mut self, span: Span, state: SendState) {
        self.live_chunks -= 1;
        self.packet_observed |= state.packet.is_some();
        self.exposed |= state.ipc_exposed;
        if self.outcome.is_none() {
            match state.packet {
                Some(PacketOutcome::Written) => {
                    self.written.mark(span);
                    if self.written.complete() {
                        self.outcome = Some(TransferOutcome::Written);
                    }
                }
                Some(PacketOutcome::Failed(code)) => {
                    self.outcome = Some(TransferOutcome::Failed(code));
                }
                Some(PacketOutcome::SourceLost) => {
                    self.outcome = Some(TransferOutcome::SourceLost);
                }
                None => {}
            }
        }
        self.settle_retired();
    }

    pub(super) fn can_cancel_staged(&self) -> bool {
        !self.packet_observed
            && !self.queued
            && !self.exposed
            && matches!(self.outcome, None | Some(TransferOutcome::Unsent))
    }

    pub(super) fn cancel_staged(&mut self, removed: usize) {
        debug_assert_eq!(self.live_chunks, removed, "all staged chunks were found");
        self.live_chunks = 0;
        self.job = JobState::Retired;
        self.outcome = Some(TransferOutcome::Unsent);
    }

    fn settle_retired(&mut self) {
        if matches!(self.job, JobState::Retired)
            && self.live_chunks == 0
            && self.outcome.is_none()
            && !self.written.complete()
        {
            self.outcome = Some(if self.queued || self.exposed || self.packet_observed {
                TransferOutcome::Incomplete
            } else {
                TransferOutcome::Unsent
            });
        }
    }
}

pub(super) struct Transfers {
    // Common Job serials are unique and increasing; removal preserves order.
    rows: VecDeque<Transfer>,
}

impl Transfers {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        slots::check_limit::<Transfer>(limit)?;
        Ok(Self {
            rows: VecDeque::new(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn source_debts(&self, source: &Source) -> usize {
        self.rows
            .iter()
            .filter(|row| &row.id.source == source)
            .count()
    }

    pub(super) fn reserve(&mut self, limit: usize) -> Result<(), Error> {
        slots::reserve_deque(&mut self.rows, limit)
    }

    pub(super) fn push(&mut self, row: Transfer) {
        debug_assert!(self.rows.back().is_none_or(|last| last.id.job < row.id.job));
        debug_assert!(self.rows.len() < self.rows.capacity());
        self.rows.push_back(row);
    }

    pub(super) fn position_by_job(&self, job: u64) -> Option<usize> {
        let first = self.rows.front()?.id.job;
        if first == job {
            return Some(0);
        }
        if first > job || self.rows.back()?.id.job < job {
            return None;
        }
        self.rows.binary_search_by_key(&job, |row| row.id.job).ok()
    }

    pub(super) fn position(&self, id: &TransferId) -> Option<usize> {
        let index = self.position_by_job(id.job)?;
        (self.rows[index].id == *id).then_some(index)
    }

    pub(super) fn find(&self, id: &TransferId) -> Option<&Transfer> {
        Some(&self.rows[self.position(id)?])
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<Transfer> {
        let row = self.rows.remove(index)?;
        if self.rows.capacity() > slots::INITIAL_RESERVATION {
            self.release_idle_storage();
        }
        Some(row)
    }

    pub(super) fn release_idle_storage(&mut self) {
        if self.rows.is_empty() {
            self.rows = VecDeque::new();
        }
    }
}

impl Index<usize> for Transfers {
    type Output = Transfer;

    fn index(&self, index: usize) -> &Self::Output {
        &self.rows[index]
    }
}

impl IndexMut<usize> for Transfers {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.rows[index]
    }
}
