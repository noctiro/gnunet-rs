//! Pending originals, first-pass gates and local control deduplication.
use super::{Job, Traffic, slots};
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_client::transport::send_preference;
use gnunet_types::Error;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct StreamEntry {
    peer: usize,
    origin: u64,
    job: u64,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum PendingControl {
    Challenge(u64),
    Flow(usize),
}

impl PendingControl {
    pub(super) fn of(traffic: Traffic, peer: usize) -> Option<Self> {
        match traffic {
            Traffic::AddressChallenge(route) => Some(Self::Challenge(route)),
            Traffic::Flow => Some(Self::Flow(peer)),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Gates {
    stream: bool,
    fragment: bool,
}

impl Gates {
    fn of(job: &Job) -> Self {
        if job.traffic.bypasses_flow() || !job.fresh() {
            return Self::default();
        }
        Self {
            stream: job.origin.is_some(),
            fragment: job.fragment.is_some() && job.coverage.is_none(),
        }
    }
}

#[must_use = "return or retire the original Job with its first-pass gates"]
pub(super) struct CheckedOut {
    pub(super) job: Job,
    before: Gates,
}

pub(super) struct Jobs {
    rows: VecDeque<Job>,
    order: Order,
    // A local control keeps its key until its original retires, even while
    // checked out or deferred. Unrelated traffic never reserves this index.
    controls: Vec<PendingControl>,
}

struct Order {
    // Fresh work only, ordered by (peer slot, original submitter, Job serial).
    streams: Vec<StreamEntry>,
    // At most one partially staged fragment train without ACK coverage per peer.
    fragments: Vec<usize>,
    peer_limit: usize,
}

impl Jobs {
    pub(super) fn new(limit: usize, peer_limit: usize) -> Result<Self, Error> {
        slots::check_limit::<Job>(limit)?;
        slots::check_limit::<StreamEntry>(limit)?;
        slots::check_limit::<PendingControl>(limit)?;
        slots::check_limit::<usize>(peer_limit)?;
        Ok(Self {
            rows: VecDeque::new(),
            controls: Vec::new(),
            order: Order {
                streams: Vec::new(),
                fragments: Vec::new(),
                peer_limit,
            },
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Job> {
        self.rows.iter()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Job> {
        self.rows.iter_mut()
    }

    pub(super) fn position(&self, serial: u64) -> Option<usize> {
        self.rows.iter().position(|job| job.id == serial)
    }

    pub(super) fn front(&self) -> Option<&Job> {
        self.rows.front()
    }

    pub(super) fn rotate_front(&mut self) {
        self.rows.rotate_left(1);
    }

    pub(super) fn has_control(&self, key: PendingControl) -> bool {
        self.controls.binary_search(&key).is_ok()
    }

    pub(super) fn reserve(
        &mut self,
        limit: usize,
        has_stream: bool,
        control: Option<PendingControl>,
    ) -> Result<(), Error> {
        if let Some(key) = control {
            if self.has_control(key) {
                return Err(Error::Conflict);
            }
            slots::reserve_vec(&mut self.controls, limit)?;
        }
        slots::reserve_deque(&mut self.rows, limit)?;
        if has_stream {
            slots::reserve_vec(&mut self.order.streams, limit)?;
        }
        Ok(())
    }

    pub(super) fn reserve_fragment(&mut self) -> Result<(), Error> {
        slots::reserve_vec(&mut self.order.fragments, self.order.peer_limit)
    }

    pub(super) fn push(&mut self, job: Job) {
        debug_assert!(self.rows.len() < self.rows.capacity());
        self.order.update(&job, Gates::default(), Gates::of(&job));
        update_control(&mut self.controls, &job, true);
        self.rows.push_back(job);
    }

    pub(super) fn checkout(&mut self, now: u64, retry: bool) -> Option<CheckedOut> {
        let has_other_jobs = self.rows.len() > 1;
        let job = self.rows.front_mut()?;
        // Keep expired originals for teardown of their CORE credit; only an
        // explicit retry reopens a retained resource refusal.
        if (job.expires != u64::MAX && now >= job.expires) || (job.deferred.is_some() && !retry) {
            self.rotate_front();
            return None;
        }
        job.deferred = None;
        if has_other_jobs && !job.complete() && self.order.blocked(job) {
            self.rotate_front();
            return None;
        }
        let job = self.rows.pop_front()?;
        let before = Gates::of(&job);
        // Its own gates cannot block this Job. Keep them present until we
        // know whether this dispatch made progress, including on refusal.
        Some(CheckedOut { job, before })
    }

    pub(super) fn requeue(&mut self, work: CheckedOut) {
        self.order
            .update(&work.job, work.before, Gates::of(&work.job));
        self.rows.push_back(work.job);
    }

    pub(super) fn finish(&mut self, work: CheckedOut) -> Job {
        self.order.update(&work.job, work.before, Gates::default());
        update_control(&mut self.controls, &work.job, false);
        self.trim_rows();
        work.job
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<Job> {
        let job = self.rows.remove(index)?;
        self.order.update(&job, Gates::of(&job), Gates::default());
        update_control(&mut self.controls, &job, false);
        self.trim_rows();
        Some(job)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Job) -> bool) {
        let Self {
            rows,
            order,
            controls,
        } = self;
        rows.retain(|job| {
            if keep(job) {
                return true;
            }
            order.update(job, Gates::of(job), Gates::default());
            update_control(controls, job, false);
            false
        });
        self.trim_rows();
    }

    fn trim_rows(&mut self) {
        if self.rows.is_empty() && self.rows.capacity() > slots::INITIAL_RESERVATION {
            self.rows = VecDeque::new();
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    #[cfg(test)]
    pub(super) fn back(&self) -> Option<&Job> {
        self.rows.back()
    }

    #[cfg(test)]
    pub(super) fn back_mut(&mut self) -> Option<&mut Job> {
        self.rows.back_mut()
    }
}

impl Order {
    fn blocked(&self, job: &Job) -> bool {
        if job.traffic.bypasses_flow() {
            return false;
        }
        // Explicit reordering may pass an older original. That original
        // still gates its later ordered siblings until its first pass ends.
        if job.fresh_offset() == 0
            && job.preferences & (send_preference::LOW_LATENCY | send_preference::OUT_OF_ORDER) == 0
            && let Some(origin) = job.origin.as_ref()
        {
            let stream = (job.peer_slot, origin.serial);
            let first = self
                .streams
                .partition_point(|row| (row.peer, row.origin) < stream);
            if self
                .streams
                .get(first)
                .is_some_and(|row| (row.peer, row.origin) == stream && row.job < job.id)
            {
                return true;
            }
        }
        job.fragment.is_none() && self.fragments.binary_search(&job.peer_slot).is_ok()
    }

    fn update(&mut self, job: &Job, before: Gates, after: Gates) {
        if before.stream != after.stream
            && let Some(origin) = job.origin.as_ref()
        {
            update_gate(
                &mut self.streams,
                StreamEntry {
                    peer: job.peer_slot,
                    origin: origin.serial,
                    job: job.id,
                },
                after.stream,
            );
        }
        if before.fragment != after.fragment {
            update_gate(&mut self.fragments, job.peer_slot, after.fragment);
        }
    }
}

impl core::ops::Index<usize> for Jobs {
    type Output = Job;

    fn index(&self, index: usize) -> &Job {
        &self.rows[index]
    }
}

fn update_gate<T: Ord>(rows: &mut Vec<T>, key: T, present: bool) {
    match (rows.binary_search(&key), present) {
        (Ok(index), false) => {
            rows.remove(index);
            if rows.capacity() > slots::INITIAL_RESERVATION {
                slots::release_empty(rows);
            }
        }
        (Err(index), true) => {
            debug_assert!(rows.len() < rows.capacity());
            rows.insert(index, key);
        }
        _ => debug_assert!(false, "a Job's index membership changes exactly once"),
    }
}

fn update_control(controls: &mut Vec<PendingControl>, job: &Job, present: bool) {
    if let Some(key) = PendingControl::of(job.traffic, job.peer_slot) {
        update_gate(controls, key, present);
    }
}
