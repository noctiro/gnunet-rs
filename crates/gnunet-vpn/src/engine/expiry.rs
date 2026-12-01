//! Only sweep rows when a release gate or idle deadline can have elapsed.
use super::{Engine, LeaseRelease, Phase, Reference};
use gnunet_types::{AbsoluteTime, Error, MonoInstant};

#[derive(Default)]
pub(super) struct Expiry {
    leases: LeaseSweep,
    oldest_flow: Option<MonoInstant>,
}

impl Expiry {
    pub(super) fn note_lease(&mut self, release: LeaseRelease) {
        self.leases.note(release);
    }

    pub(super) fn note_flow(&mut self, used: MonoInstant) {
        // New and refreshed activity can only move the deadline later. A
        // stale minimum causes at most an early sweep, never a late close.
        self.oldest_flow.get_or_insert(used);
    }
}

#[derive(Default)]
struct LeaseSweep {
    absolute: Option<AbsoluteTime>,
    submission: Option<MonoInstant>,
}

impl LeaseSweep {
    fn note(&mut self, release: LeaseRelease) {
        match release {
            LeaseRelease::Absolute(at) => keep_first(&mut self.absolute, at),
            LeaseRelease::Submission(at) => keep_first(&mut self.submission, at),
            LeaseRelease::Held => {}
        }
    }

    fn due(&self, absolute: AbsoluteTime, activity: MonoInstant) -> bool {
        self.absolute.is_some_and(|at| at <= absolute)
            || self.submission.is_some_and(|at| at <= activity)
    }
}

fn keep_first<T: Copy + Ord>(first: &mut Option<T>, at: T) {
    *first = Some(first.map_or(at, |previous| previous.min(at)));
}

fn idle(activity: MonoInstant, last_used: MonoInstant, idle_micros: u64) -> bool {
    activity
        .duration_since(last_used)
        .is_ok_and(|elapsed| elapsed.0 >= idle_micros)
}

impl Engine<'_, '_, '_> {
    /// Expire wire leases in absolute time and idle flows in the original
    /// native activity epoch. Wall clock adjustments do not change idle time.
    ///
    /// # Errors
    /// Returns `TimeUncertain` if native activity regressed.
    pub fn expire(
        &mut self,
        absolute: AbsoluteTime,
        activity: MonoInstant,
    ) -> Result<usize, Error> {
        self.observe_activity(activity)?;
        let mut count = self.expire_leases(absolute, activity);
        if self
            .expiry
            .oldest_flow
            .is_none_or(|oldest| !idle(activity, oldest, self.limits.idle_micros))
        {
            return Ok(count);
        }

        let mut oldest = None;
        for row in 0..self.store.flows.span() {
            let Some(flow) = self
                .store
                .flows
                .get(row)
                .filter(|f| f.phase != Phase::Closing)
            else {
                continue;
            };
            if idle(activity, flow.used, self.limits.idle_micros) {
                self.close_flow(
                    self.flow(Reference {
                        row,
                        serial: flow.serial,
                    }),
                    Error::Deadline,
                )?;
                count += 1;
            } else {
                keep_first(&mut oldest, flow.used);
            }
        }
        self.expiry.oldest_flow = oldest;
        Ok(count)
    }

    fn expire_leases(&mut self, absolute: AbsoluteTime, activity: MonoInstant) -> usize {
        if !self.expiry.leases.due(absolute, activity) {
            return 0;
        }
        let mut next = LeaseSweep::default();
        let count = self.store.leases.remove_where(|lease| {
            let release = lease.release_gate(Some(activity));
            if matches!(release, LeaseRelease::Absolute(at) if at <= absolute) {
                return true;
            }
            next.note(release);
            false
        });
        self.expiry.leases = next;
        count
    }
}
