//! Admission, ranking and retirement over stable route slots.
use super::{
    Candidate, Evidence, Freshness, Instance, Route, RouteId, SendPolicy, rank,
    storage::{Lease, Path, Rows, Slots, Stored},
};
use crate::{PeerId, time::DeadlineSweep};
use core::{num::NonZeroU64, ops::ControlFlow};
use gnunet_types::{Error, MonoInstant};

#[cfg(feature = "alloc")]
use super::storage::IndexedRows;

#[cfg(test)]
mod tests;

impl<'a> Stored<'a> {
    pub(super) fn rank(&self) -> (bool, usize, u64) {
        rank(
            self.lease.evidence.freshness(),
            self.path.len(),
            self.lease.evidence.rtt(),
        )
    }

    fn eligible(
        &self,
        policy: SendPolicy,
        now: MonoInstant,
        live: &mut impl FnMut(Evidence) -> bool,
        reachable: &mut impl FnMut(PeerId) -> bool,
    ) -> bool {
        policy.permits(self.lease.evidence.freshness())
            && self.lease.until > now
            && live(self.lease.evidence)
            && reachable(self.path[0])
    }

    pub(super) fn view<'id>(self, domain: &'id Instance, index: usize) -> Route<'id, 'a> {
        Route {
            id: RouteId {
                domain,
                index,
                serial: self.lease.serial,
            },
            path: self.path,
            until: self.lease.until,
            rtt: self.lease.evidence.rtt(),
            freshness: self.lease.evidence.freshness(),
        }
    }
}

pub(super) struct Table<'slots> {
    slots: Slots<'slots>,
    // One past the last live lease. Holes do not move other routes or change
    // their identities. Lookups never scan the unused tail of the backing.
    used: usize,
    // First hole below used, or used itself when all preceding slots are live.
    vacant: usize,
    expiry: DeadlineSweep,
    revision: Option<NonZeroU64>,
}

impl<'slots> Table<'slots> {
    pub(super) fn new(slots: Slots<'slots>) -> Result<Self, Error> {
        if slots.view(slots.len()).iter().next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(Self {
            slots,
            used: 0,
            vacant: 0,
            expiry: DeadlineSweep::default(),
            revision: Some(NonZeroU64::MIN),
        })
    }

    pub(super) fn revision(&self) -> Option<NonZeroU64> {
        self.revision
    }

    fn changed(&mut self) {
        // Exhaustion disables equality shortcuts without preventing retirement.
        self.revision = self.revision.and_then(|n| n.checked_add(1));
    }

    pub(super) fn view(&self) -> View<'_> {
        View(self.slots.view(self.used))
    }

    pub(super) fn advance(&mut self, now: MonoInstant) {
        if self.expiry.start(now) {
            let mut next = DeadlineSweep::default();
            self.retire_where(|lease, _| {
                if lease.until <= now {
                    true
                } else {
                    next.include(lease.until);
                    false
                }
            });
            self.expiry = next;
        }
    }

    pub(super) fn source_lost(&mut self, serial: NonZeroU64) {
        self.retire_where(|lease, _| {
            matches!(lease.evidence, Evidence::Reverse { source, .. } if source == serial)
        });
    }

    pub(super) fn neighbour_lost(&mut self, peer: PeerId) -> usize {
        self.retire_where(|_, first_hop| first_hop == peer)
    }

    fn retire_where(&mut self, mut remove: impl FnMut(&Lease, PeerId) -> bool) -> usize {
        let retired = self
            .slots
            .retire(self.used, |stored| remove(stored.lease, stored.path[0]));
        self.used = retired.used;
        self.vacant = retired.vacant;
        if self.used == 0 {
            self.expiry = DeadlineSweep::default();
        }
        if retired.removed != 0 {
            self.changed();
        }
        retired.removed
    }

    pub(super) fn insert(
        &mut self,
        instance: &Instance,
        paths_per_target: usize,
        local: PeerId,
        path: &[PeerId],
        until: MonoInstant,
        evidence: Evidence,
    ) -> Result<bool, Error> {
        let incoming = Path::new(local, path)?;
        let mut same_worst = None;
        let mut count = 0;
        let same_path =
            self.slots
                .view(self.used)
                .scan_target(incoming.target(), |index, stored| {
                    if stored.path == path {
                        return ControlFlow::Break((index, stored.lease));
                    }
                    count += 1;
                    let rank = stored.rank();
                    if same_worst.is_none_or(|(_, worst)| rank >= worst) {
                        same_worst = Some((index, rank));
                    }
                    ControlFlow::Continue(())
                });
        if let ControlFlow::Break((index, previous)) = same_path {
            if (evidence.freshness() == Freshness::Confirmed
                || previous.evidence.freshness() == Freshness::Passive)
                && (previous.until != until || previous.evidence != evidence)
            {
                let serial = if previous.evidence.same_admission(evidence) {
                    previous.serial
                } else {
                    instance.next()?
                };
                *self.slots.lease_mut(index).ok_or(Error::Conflict)? = Lease {
                    serial,
                    until,
                    evidence,
                };
                self.expiry.include(until);
                self.changed();
            }
            return Ok(true);
        }
        let index = if count >= paths_per_target {
            let (index, worst) = same_worst.ok_or(Error::Conflict)?;
            if rank(evidence.freshness(), path.len(), evidence.rtt()) >= worst {
                return Ok(false);
            }
            index
        } else {
            self.vacant
        };
        self.slots.replace(index, incoming, || {
            Ok(Lease {
                serial: instance.next()?,
                until,
                evidence,
            })
        })?;
        self.used = self.used.max(index + 1);
        if index == self.vacant {
            self.vacant = self.slots.view(self.used).next_vacant(index + 1);
        }
        self.expiry.include(until);
        self.changed();
        Ok(true)
    }

    pub(super) fn current<'id>(
        &self,
        id: RouteId<'id>,
        now: MonoInstant,
        live: impl FnOnce(Evidence) -> bool,
    ) -> Result<Route<'id, '_>, Error> {
        let stored = self
            .slots
            .view(self.used)
            .get(id.index)
            .filter(|stored| {
                stored.lease.serial == id.serial
                    && stored.lease.until > now
                    && live(stored.lease.evidence)
            })
            .ok_or(Error::StaleGeneration)?;
        Ok(stored.view(id.domain, id.index))
    }
}

#[derive(Clone, Copy)]
pub(super) struct View<'table>(Rows<'table>);

impl<'table> View<'table> {
    #[cfg(feature = "alloc")]
    pub(super) fn indexed(self) -> Option<Indexed<'table>> {
        Some(Indexed(self.0.indexed()?))
    }

    pub(super) fn targets(
        self,
        now: MonoInstant,
        mut live: impl FnMut(Evidence) -> bool,
    ) -> impl Iterator<Item = PeerId> {
        self.0
            .iter()
            .filter(move |(_, stored)| stored.lease.until > now && live(stored.lease.evidence))
            .map(|(_, stored)| *stored.target())
    }

    pub(super) fn select<'id>(
        self,
        domain: &'id Instance,
        target: PeerId,
        policy: SendPolicy,
        now: MonoInstant,
        mut live: impl FnMut(Evidence) -> bool,
        mut reachable: impl FnMut(PeerId) -> bool,
    ) -> Option<Candidate<'id, 'table>> {
        let mut best = None;
        let _scan: ControlFlow<()> = self.0.scan_target(&target, |index, stored| {
            if stored.eligible(policy, now, &mut live, &mut reachable) {
                let rank = stored.rank();
                if best
                    .as_ref()
                    .is_none_or(|(_, _, best_rank)| rank < *best_rank)
                {
                    best = Some((index, stored, rank));
                }
            }
            ControlFlow::Continue(())
        });
        best.map(|(index, stored, _)| Candidate {
            domain,
            index,
            stored,
        })
    }

    pub(super) fn candidates<'id>(
        self,
        domain: &'id Instance,
        policy: SendPolicy,
        now: MonoInstant,
        mut live: impl FnMut(Evidence) -> bool,
        mut reachable: impl FnMut(PeerId) -> bool,
    ) -> impl Iterator<Item = Candidate<'id, 'table>> {
        self.0.iter().filter_map(move |(index, stored)| {
            stored
                .eligible(policy, now, &mut live, &mut reachable)
                .then_some(Candidate {
                    domain,
                    index,
                    stored,
                })
        })
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
pub(super) struct Indexed<'table>(IndexedRows<'table>);

#[cfg(feature = "alloc")]
impl<'table> Indexed<'table> {
    pub(super) fn as_view(self) -> View<'table> {
        View(Rows::from_index(self.0))
    }

    pub(super) fn preferred<'id>(
        self,
        domain: &'id Instance,
        policy: SendPolicy,
        now: MonoInstant,
        mut live: impl FnMut(Evidence) -> bool,
        mut reachable: impl FnMut(PeerId) -> bool,
    ) -> impl Iterator<Item = Candidate<'id, 'table>> {
        self.0.groups().filter_map(move |group| {
            let (index, stored) = group
                .filter(|(_, stored)| stored.eligible(policy, now, &mut live, &mut reachable))
                .min_by_key(|(index, stored)| (stored.rank(), *index))?;
            Some(Candidate {
                domain,
                index,
                stored,
            })
        })
    }
}
