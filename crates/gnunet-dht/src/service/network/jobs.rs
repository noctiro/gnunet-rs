//! Pending peer jobs and their complete wire charges.

use super::{
    Job, JobKind, Limits, Peer, PeerFrame, PutId,
    frames::{Pending, Staged, State, WireFrame, WireFrames},
    lookup::GetBatch,
    queue::remove_owned,
    schedule::Expiry,
};
use crate::service::payloads::{Payload, Payloads};
use alloc::{collections::VecDeque, vec::Vec};
use core::num::NonZeroUsize;
use gnunet_crypto::EddsaPublicKey;
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(super) enum Terminal {
    Admitted,
    Retired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Class {
    Retire,
    Result,
    Request,
    Signing,
    Discarded,
}

impl Class {
    const COUNT: usize = Self::Discarded as usize + 1;

    fn of(job: &Pending<'_>) -> Self {
        match job.state {
            State::Queued if job.kind == JobKind::Result => Self::Result,
            State::Queued => Self::Request,
            State::Signing => Self::Signing,
            State::Retiring => Self::Retire,
            State::Discarded => Self::Discarded,
        }
    }
}

enum RetirePass {
    Marked,
    Due(u64),
}

/// A nonempty consecutive serial range reserved by one fanout plan.
#[derive(Clone, Copy)]
pub(super) struct JobSpan {
    first: u64,
    count: NonZeroUsize,
}

impl JobSpan {
    pub(super) fn new(first: u64, count: NonZeroUsize) -> Result<Self, Error> {
        first
            .checked_add((count.get() - 1) as u64)
            .ok_or(Error::Overflow)?;
        Ok(Self { first, count })
    }

    pub(super) const fn count(self) -> NonZeroUsize {
        self.count
    }

    fn last(self) -> u64 {
        self.first + (self.count.get() - 1) as u64
    }
}

pub(super) struct Jobs<'id> {
    // Original serial order is independent of transmission preference classes.
    rows: VecDeque<Pending<'id>>,
    frames: WireFrames,
    bytes: usize,
    limit: Charge,
    expiry: Expiry,
    removed: Removed,
    counts: [usize; Class::COUNT],
}

#[derive(Default)]
struct Removed {
    gets: u64,
    puts: u64,
}

impl Removed {
    /// New serials cannot enter an original batch. Only removing its work can
    /// unblock a retry; an admitted PUT permanently leaves the retry queue.
    fn job(&mut self, job: &Pending<'_>, terminal: Terminal) {
        // Each removal consumes a distinct issued serial, so neither count can
        // exceed the owner's checked u64 serial counter.
        if job.kind == JobKind::Get {
            self.gets += 1;
        }
        if job.put.is_some() && matches!(terminal, Terminal::Retired) {
            self.puts += 1;
        }
    }
}

impl<'id> Jobs<'id> {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        validate_array_capacity::<Pending<'id>>(limits.output_frames)?;
        Ok(Self {
            rows: VecDeque::new(),
            frames: WireFrames::default(),
            bytes: 0,
            limit: Charge {
                frames: limits.output_frames,
                bytes: limits.output_bytes,
            },
            expiry: Expiry::default(),
            removed: Removed::default(),
            counts: [0; Class::COUNT],
        })
    }

    pub(super) fn usage(&self) -> Charge {
        Charge {
            frames: self.rows.len(),
            bytes: self.bytes,
        }
    }

    pub(super) fn rows(&self) -> &VecDeque<Pending<'id>> {
        &self.rows
    }

    pub(super) fn in_class(&self, class: Class) -> impl Iterator<Item = &Pending<'id>> {
        let len = if self.counts[class as usize] == 0 {
            0
        } else {
            self.rows.len()
        };
        self.rows
            .range(..len)
            .filter(move |job| Class::of(job) == class)
    }

    pub(super) fn issued(&self) -> usize {
        self.counts[Class::Signing as usize] + self.counts[Class::Retire as usize]
    }

    pub(super) fn get_epoch(&self) -> u64 {
        self.removed.gets
    }

    pub(super) fn put_epoch(&self) -> u64 {
        self.removed.puts
    }

    pub(super) fn next_expiry(&self) -> Option<u64> {
        self.expiry.next(
            self.rows
                .iter()
                .filter(|job| !job.state.retiring())
                .map(|job| job.until),
        )
    }

    pub(super) fn expire(
        &mut self,
        now: u64,
        payloads: &mut Payloads,
        retire: impl FnMut(Option<Job<'id>>),
    ) {
        self.expiry.refresh(
            self.rows
                .iter()
                .filter(|job| !job.state.retiring())
                .map(|job| job.until),
        );
        if !self.expiry.needs_pass(now) {
            return;
        }
        self.expiry = Expiry::default();
        self.remove_retired(RetirePass::Due(now), payloads, retire);
    }

    pub(super) fn retire(&mut self, index: usize) {
        Self::mark_retiring(&mut self.rows[index], &mut self.expiry, &mut self.counts);
    }

    pub(super) fn retire_matching(&mut self, matches: impl Fn(&Pending<'id>) -> bool) {
        for job in self.rows.iter_mut().filter(|job| matches(job)) {
            Self::mark_retiring(job, &mut self.expiry, &mut self.counts);
        }
    }

    fn mark_retiring(
        job: &mut Pending<'id>,
        expiry: &mut Expiry,
        counts: &mut [usize; Class::COUNT],
    ) -> bool {
        let next = match job.state {
            State::Queued => State::Discarded,
            State::Signing => State::Retiring,
            State::Retiring | State::Discarded => return false,
        };
        expiry.remove(job.until);
        Self::set_state(job, next, counts);
        next == State::Discarded
    }

    fn set_state(job: &mut Pending<'id>, state: State, counts: &mut [usize; Class::COUNT]) {
        counts[Class::of(job) as usize] -= 1;
        job.state = state;
        counts[Class::of(job) as usize] += 1;
    }

    pub(super) fn start_signature(&mut self, index: usize) -> Result<(), Error> {
        let job = &mut self.rows[index];
        if job.state != State::Queued || !job.frame.needs_signature() {
            return Err(Error::Conflict);
        }
        Self::set_state(job, State::Signing, &mut self.counts);
        Ok(())
    }

    pub(super) fn seal(
        &mut self,
        index: usize,
        sender: EddsaPublicKey,
        successor: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        let job = &mut self.rows[index];
        job.frame.seal(sender, successor, signature)?;
        Self::set_state(job, State::Queued, &mut self.counts);
        Ok(())
    }

    pub(super) fn check(&self, extra: Charge) -> Result<(), Error> {
        let total = self.usage().checked_add(extra)?;
        if total.frames > self.limit.frames || total.bytes > self.limit.bytes {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub(super) fn reserve(&mut self, extra: Charge) -> Result<(), Error> {
        self.check(extra)?;
        try_reserve_bounded_deque(&mut self.rows, self.limit.frames, extra.frames)
    }

    pub(super) fn reserve_shared(&mut self, extra: Charge) -> Result<(), Error> {
        self.reserve(extra)?;
        self.frames.reserve()
    }

    pub(super) fn reserve_get(
        &mut self,
        batch: Option<&GetBatch<'id>>,
        preceding: Charge,
    ) -> Result<(), Error> {
        if let Some(batch) = batch {
            self.reserve_shared(preceding.checked_add(batch.charge()?)?)?;
        } else {
            self.reserve(preceding)?;
        }
        Ok(())
    }

    /// Install once after all fallible staging; each pending job owns one interest.
    pub(super) fn commit_get(
        &mut self,
        batch: Option<GetBatch<'id>>,
        monitor: Option<Job<'id>>,
        serial: &mut u64,
    ) -> Option<JobSpan> {
        let batch = batch?;
        let first = batch.first;
        let wire_len = batch.wire.len();
        let recipients = batch.plan.selected().enumerate().map(|(offset, peer)| {
            // The entire serial range was checked before encoding the batch.
            let job = Job {
                serial: first.serial + offset as u64,
                ..first
            };
            (job, peer)
        });
        self.append_shared(batch.wire, recipients, serial, |job, peer, frame| {
            let mut pending = Pending::get(job, peer, frame, wire_len, batch.options, batch.until);
            pending.monitor = monitor;
            pending
        });
        Some(batch.span)
    }

    /// Attach one interest per job without allocating after reservation.
    pub(super) fn append_shared(
        &mut self,
        wire: Vec<u8>,
        recipients: impl Iterator<Item = (Job<'id>, Peer<'id>)>,
        serial: &mut u64,
        mut build: impl FnMut(Job<'id>, Peer<'id>, WireFrame) -> Pending<'id>,
    ) {
        let original = self.frames.install(wire);
        for (job, peer) in recipients {
            let interest = self.frames.retain(&original);
            self.append(build(job, peer, interest), serial);
        }
        self.frames.release(original);
    }

    pub(super) fn has_jobs(&self, span: JobSpan) -> bool {
        self.rows
            .get(self.span_start(span))
            .is_some_and(|row| row.job.serial <= span.last())
    }

    /// Mark only the still-owned jobs in this original range. The return value
    /// indicates whether any unissued job needs pruning.
    pub(super) fn retire_span(&mut self, span: JobSpan) -> bool {
        let mut prune = false;
        let start = self.span_start(span);
        let last = span.last();
        for row in self
            .rows
            .range_mut(start..)
            .take_while(|row| row.job.serial <= last)
        {
            prune |= Self::mark_retiring(row, &mut self.expiry, &mut self.counts);
        }
        prune
    }

    pub(super) fn detach_put(&mut self, span: JobSpan) {
        let first = self.span_start(span);
        let last = span.last();
        for row in self
            .rows
            .range_mut(first..)
            .take_while(|row| row.job.serial <= last)
        {
            row.put = None;
        }
    }

    fn span_start(&self, span: JobSpan) -> usize {
        self.rows.partition_point(|row| row.job.serial < span.first)
    }

    pub(super) fn commit_staged(
        &mut self,
        stage: Vec<Staged<'id>>,
        payloads: &mut Payloads,
        payload: &Payload,
        serial: &mut u64,
    ) {
        for job in stage {
            self.append(job.attach(payloads.retain(payload)), serial);
        }
    }

    pub(super) fn view<'a>(
        &'a self,
        job: &'a Pending<'id>,
        payloads: &'a Payloads,
    ) -> Option<PeerFrame<'a>> {
        job.frame.view(&self.frames, payloads)
    }

    pub(super) fn append(&mut self, job: Pending<'id>, serial: &mut u64) {
        debug_assert!(job.job.serial > *serial);
        debug_assert!(
            self.rows.len() < self.rows.capacity(),
            "job rows must be reserved"
        );
        *serial = job.job.serial;
        self.bytes += job.frame.wire_len();
        if !job.state.retiring() {
            self.expiry.add(job.until);
        }
        self.counts[Class::of(&job) as usize] += 1;
        self.rows.push_back(job);
    }

    pub(super) fn remove(
        &mut self,
        index: usize,
        payloads: &mut Payloads,
        terminal: Terminal,
    ) -> Option<(Option<Job<'id>>, Option<PutId<'id>>)> {
        let job = self.rows.remove(index)?;
        if !job.state.retiring() {
            self.expiry.remove(job.until);
        }
        self.counts[Class::of(&job) as usize] -= 1;
        self.removed.job(&job, terminal);
        self.bytes -= job.frame.wire_len();
        job.frame.release(&mut self.frames, payloads);
        self.reclaim_rows();
        Some((job.monitor, job.put))
    }

    // Unissued jobs can retire while another fanout is staged. Reclaim only
    // at boundaries where no prepared fanout can still use its spare rows.
    pub(super) fn reclaim_rows(&mut self) {
        reclaim_sparse_deque(&mut self.rows);
    }

    pub(super) fn prune_unissued(
        &mut self,
        payloads: &mut Payloads,
        retire: impl FnMut(Option<Job<'id>>),
    ) {
        if self.counts[Class::Discarded as usize] != 0 {
            self.remove_retired(RetirePass::Marked, payloads, retire);
        }
    }

    fn remove_retired(
        &mut self,
        pass: RetirePass,
        payloads: &mut Payloads,
        mut retire: impl FnMut(Option<Job<'id>>),
    ) {
        let counts = &mut self.counts;
        let expiry = &mut self.expiry;
        remove_owned(
            &mut self.rows,
            |job| {
                let remove = match (job.state, &pass) {
                    (State::Discarded, _) => true,
                    (State::Retiring, _) | (_, RetirePass::Marked) => false,
                    (_, RetirePass::Due(now)) if job.until > *now => {
                        expiry.add(job.until);
                        false
                    }
                    (State::Signing, RetirePass::Due(_)) => {
                        Self::set_state(job, State::Retiring, counts);
                        false
                    }
                    (State::Queued, RetirePass::Due(_)) => true,
                };
                if remove {
                    counts[Class::of(job) as usize] -= 1;
                }
                remove
            },
            |job| {
                self.removed.job(&job, Terminal::Retired);
                self.bytes -= job.frame.wire_len();
                job.frame.release(&mut self.frames, payloads);
                retire(job.monitor);
            },
        );
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct Charge {
    pub(super) frames: usize,
    pub(super) bytes: usize,
}

impl Charge {
    pub(super) fn frames(frames: usize, frame_len: usize) -> Result<Self, Error> {
        Ok(Self {
            frames,
            bytes: frame_len.checked_mul(frames).ok_or(Error::Overflow)?,
        })
    }

    pub(super) const fn frame(bytes: usize) -> Self {
        Self { frames: 1, bytes }
    }

    pub(super) fn checked_add(self, extra: Self) -> Result<Self, Error> {
        Ok(Self {
            frames: self
                .frames
                .checked_add(extra.frames)
                .ok_or(Error::Overflow)?,
            bytes: self.bytes.checked_add(extra.bytes).ok_or(Error::Overflow)?,
        })
    }

    pub(super) fn of<Tail>(stage: &[Pending<'_, Tail>]) -> Result<Self, Error> {
        Ok(Self {
            frames: stage.len(),
            bytes: stage.iter().try_fold(0usize, |n, p| {
                n.checked_add(p.frame.wire_len()).ok_or(Error::Overflow)
            })?,
        })
    }
}
