use super::Preference;
use crate::{ClientId, PeerId};
use alloc::{sync::Arc, vec::Vec};
use gnunet_resources::{
    PackedSlot, PackedSlotHeap, PackedSlots, reclaim_sparse, try_reserve_bounded,
};
use gnunet_types::Error;

// Local retry policy, not a promise of exact C scheduler timing.
const RETRY_MIN: u32 = 1_000_000;
const RETRY_MAX: u32 = 60_000_000;

/// One original address-discovery lease for a live application suggestion.
/// A matching peer or integer alone cannot reconstruct its authority.
#[derive(Clone, Debug)]
pub struct Discovery {
    instance: Arc<()>,
    slot: PackedSlot,
    attempt: u64,
    peer: PeerId,
    cursor: usize,
}

impl PartialEq for Discovery {
    fn eq(&self, other: &Self) -> bool {
        self.attempt == other.attempt && Arc::ptr_eq(&self.instance, &other.instance)
    }
}

impl Eq for Discovery {}

impl Discovery {
    /// Expected peer. Addresses remain untrusted until communicator authentication.
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }
    /// Resume position within the source's bounded candidate enumeration.
    /// It is local scheduling metadata, not protocol correlation or authority.
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }
}

#[derive(Clone, Copy)]
enum Schedule {
    Waiting {
        due: u64,
        order: u64,
        cursor: usize,
        backoff: u32,
    },
    Leased {
        attempt: u64,
        backoff: u32,
    },
    Connected {
        order: u64,
    },
    ConnectedLease {
        attempt: u64,
    },
    RestartAfterLease {
        attempt: u64,
    },
}

impl Schedule {
    fn fresh(now: u64, order: u64) -> Self {
        Self::Waiting {
            due: now,
            order,
            cursor: 0,
            backoff: RETRY_MIN,
        }
    }

    fn connection_changed(self, now: u64, connected: bool) -> Self {
        match (self, connected) {
            (Self::Waiting { order, .. }, true) => Self::Connected { order },
            (Self::Leased { attempt, .. } | Self::RestartAfterLease { attempt }, true) => {
                Self::ConnectedLease { attempt }
            }
            (Self::Connected { order }, false) => Self::fresh(now, order),
            (Self::ConnectedLease { attempt }, false) => Self::RestartAfterLease { attempt },
            _ => self,
        }
    }

    fn holds(self, attempt: u64) -> bool {
        match self {
            Self::Leased {
                attempt: current, ..
            }
            | Self::ConnectedLease { attempt: current }
            | Self::RestartAfterLease { attempt: current } => current == attempt,
            Self::Waiting { .. } | Self::Connected { .. } => false,
        }
    }

    fn complete(self, now: u64, cursor: usize, finished: bool) -> Result<Self, Error> {
        match self {
            Self::Leased { attempt, backoff } => {
                let delay = if finished { backoff } else { RETRY_MIN };
                let due = now
                    .checked_add(u64::from(delay))
                    .filter(|&end| end != u64::MAX)
                    .ok_or(Error::Overflow)?;
                Ok(Self::Waiting {
                    due,
                    order: attempt,
                    cursor: if finished { 0 } else { cursor },
                    backoff: if finished {
                        (backoff * 2).min(RETRY_MAX)
                    } else {
                        backoff
                    },
                })
            }
            Self::ConnectedLease { attempt } => Ok(Self::Connected { order: attempt }),
            // The original pass can settle after a connection was lost, but
            // its previous cursor must not delay or skip the new search.
            Self::RestartAfterLease { attempt } => Ok(Self::fresh(now, attempt)),
            Self::Waiting { .. } | Self::Connected { .. } => Err(Error::Stale),
        }
    }
}

struct Request {
    // Checked against the owning Engine before indexing the physical MQ.
    owner: u64,
    preference: Preference,
    schedule: Schedule,
}

impl Request {
    fn key(&self) -> (PeerId, u64) {
        (self.preference.peer, self.owner)
    }

    fn deadline(&self) -> Option<(u64, u64)> {
        match self.schedule {
            Schedule::Waiting { due, order, .. } => Some((due, order)),
            _ => None,
        }
    }

    fn holds(&self, id: &Discovery) -> bool {
        self.preference.peer == id.peer && self.schedule.holds(id.attempt)
    }
}

pub(crate) struct Demands {
    instance: Arc<()>,
    requests: PackedSlots<Request>,
    // Ordered by peer then owner. Limit moves to the small slot identifiers.
    by_peer: Vec<PackedSlot>,
    deadlines: PackedSlotHeap,
    serial: u64,
}

impl Demands {
    pub(crate) fn new(instance: Arc<()>, maximum: usize) -> Result<Self, Error> {
        Ok(Self {
            instance,
            requests: PackedSlots::new(maximum)?,
            by_peer: Vec::new(),
            deadlines: PackedSlotHeap::default(),
            serial: 0,
        })
    }

    fn search(&self, owner: u64, peer: PeerId) -> Result<usize, usize> {
        let key = Some((peer, owner));
        self.by_peer
            .binary_search_by_key(&key, |&slot| self.requests.get(slot).map(Request::key))
    }

    pub(crate) fn add(
        &mut self,
        owner: &ClientId,
        preference: Preference,
        now: u64,
        connected: bool,
    ) -> Result<(), Error> {
        let owner = owner.serial_in(&self.instance).ok_or(Error::Stale)?;
        let rank = match self.search(owner, preference.peer) {
            Ok(_) => return Err(Error::Conflict),
            Err(rank) => rank,
        };
        if self.requests.is_full() {
            // This is a bounded request refusal, not allocator/storage failure.
            // The host retires only this original local MQ; other clients live.
            return Err(Error::WouldBlock);
        }
        let order = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let limit = self.requests.limit();
        let entry = self.requests.reserve_entry()?;
        let slot = entry.slot();
        self.deadlines.reserve(slot, limit)?;
        try_reserve_bounded(&mut self.by_peer, limit, 1)?;
        entry.insert(Request {
            owner,
            preference,
            schedule: if connected {
                Schedule::Connected { order }
            } else {
                Schedule::fresh(now, order)
            },
        });
        self.by_peer.insert(rank, slot);
        self.deadlines.attach(slot);
        self.deadlines
            .update(&self.requests, slot, Request::deadline);
        self.serial = order;
        Ok(())
    }

    fn discard(
        requests: &mut PackedSlots<Request>,
        deadlines: &mut PackedSlotHeap,
        slot: PackedSlot,
    ) {
        let _removed = requests.remove_retaining_initial_capacity(slot);
        deadlines.remove(requests, slot, Request::deadline);
    }

    fn reclaim(&mut self) {
        self.requests.reclaim_sparse_capacity();
        reclaim_sparse(&mut self.by_peer);
    }

    pub(crate) fn cancel(&mut self, owner: &ClientId, peer: PeerId) -> Result<(), Error> {
        let owner = owner.serial_in(&self.instance).ok_or(Error::Stale)?;
        let rank = self.search(owner, peer).map_err(|_| Error::NotFound)?;
        let slot = self.by_peer.remove(rank);
        Self::discard(&mut self.requests, &mut self.deadlines, slot);
        self.reclaim();
        Ok(())
    }

    pub(crate) fn close(&mut self, owner: &ClientId) {
        let Some(owner) = owner.serial_in(&self.instance) else {
            return;
        };
        let requests = &mut self.requests;
        let deadlines = &mut self.deadlines;
        self.by_peer.retain(|&slot| {
            if requests.get(slot).is_some_and(|r| r.owner == owner) {
                Self::discard(requests, deadlines, slot);
                false
            } else {
                true
            }
        });
        self.reclaim();
    }

    pub(crate) fn peer_connection_changed(&mut self, peer: PeerId, now: u64, connected: bool) {
        let first = self.by_peer.partition_point(|&slot| {
            self.requests
                .get(slot)
                .is_some_and(|r| r.preference.peer < peer)
        });
        for &slot in &self.by_peer[first..] {
            let Some(request) = self
                .requests
                .get_mut(slot)
                .filter(|r| r.preference.peer == peer)
            else {
                break;
            };
            request.schedule = request.schedule.connection_changed(now, connected);
            self.deadlines
                .update(&self.requests, slot, Request::deadline);
        }
    }

    pub(crate) fn live(&self, id: &Discovery) -> bool {
        Arc::ptr_eq(&self.instance, &id.instance)
            && self.requests.get(id.slot).is_some_and(|r| r.holds(id))
    }

    pub(crate) fn next(&mut self, now: u64) -> Result<Option<Discovery>, Error> {
        let Some((_, slot)) = self
            .deadlines
            .first(&self.requests, Request::deadline)
            .filter(|&((due, _), _)| due <= now)
        else {
            return Ok(None);
        };
        let request = self.requests.get_mut(slot).ok_or(Error::Stale)?;
        let Schedule::Waiting {
            cursor, backoff, ..
        } = request.schedule
        else {
            return Err(Error::Stale);
        };
        let attempt = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let original = Discovery {
            instance: self.instance.clone(),
            slot,
            attempt,
            peer: request.preference.peer,
            cursor,
        };
        request.schedule = Schedule::Leased { attempt, backoff };
        self.deadlines
            .update(&self.requests, slot, Request::deadline);
        self.serial = attempt;
        Ok(Some(original))
    }

    pub(crate) fn complete(
        &mut self,
        id: &Discovery,
        now: u64,
        cursor: usize,
        finished: bool,
    ) -> Result<(), Error> {
        if !Arc::ptr_eq(&self.instance, &id.instance) {
            return Err(Error::Stale);
        }
        let request = self
            .requests
            .get_mut(id.slot)
            .filter(|r| r.holds(id))
            .ok_or(Error::Stale)?;
        request.schedule = request.schedule.complete(now, cursor, finished)?;
        self.deadlines
            .update(&self.requests, id.slot, Request::deadline);
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.requests.len()
    }
}
