//! SEND_REQUEST ownership and the shared plaintext byte budget.

use gnunet_types::Error;
use gnunet_wire::official::core::{PeerId, Response};
use std::{mem, ops::Range};

pub(super) struct Budget {
    available: usize,
    retry: bool,
}

impl Budget {
    pub(super) fn new(bytes: usize) -> Self {
        Self {
            available: bytes,
            retry: false,
        }
    }

    pub(super) fn begin_retry(&mut self) -> bool {
        mem::take(&mut self.retry)
    }

    pub(super) fn retry(&mut self) {
        self.retry = true;
    }

    pub(super) fn can_afford(&self, size: u16) -> bool {
        usize::from(size) <= self.available
    }

    pub(super) fn retry_if_affordable(&mut self, size: u16) {
        if self.can_afford(size) {
            self.retry();
        }
    }

    pub(super) fn release(&mut self, bytes: usize) {
        self.available += bytes;
        if bytes != 0 {
            self.retry();
        }
    }
}

pub(super) struct Claim {
    pub(super) peer: PeerId,
    pub(super) request_id: u16,
    pub(super) size: u16,
}

enum State {
    Waiting(u16),
    Issued,
}

struct Reservation {
    peer: PeerId,
    size: u16,
    state: State,
}

#[derive(Default)]
pub(super) struct Reservations {
    claims: Vec<Reservation>,
    waiting: Range<usize>,
    minimum: Option<u16>,
    issued_bytes: usize,
}

impl Reservations {
    pub(super) const fn minimum_waiting_size(&self) -> Option<u16> {
        self.minimum
    }

    fn locate(&self, peer: &PeerId) -> Result<usize, usize> {
        self.claims.binary_search_by(|claim| claim.peer.cmp(peer))
    }

    fn refresh_minimum(&mut self) {
        let lower_bound = self.minimum.take();
        for claim in &self.claims[self.waiting.clone()] {
            if let State::Waiting(_) = claim.state {
                self.minimum = Some(self.minimum.map_or(claim.size, |size| size.min(claim.size)));
                if self.minimum == lower_bound {
                    return;
                }
            }
        }
        if self.minimum.is_none() {
            self.waiting = 0..0;
        }
    }

    pub(super) fn register(
        &mut self,
        claim: Claim,
        peer_limit: usize,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        let size = claim.size;
        let reservation = Reservation {
            peer: claim.peer,
            size,
            state: State::Waiting(claim.request_id),
        };
        let index = match self.locate(&claim.peer) {
            Ok(index) => {
                let replaced = mem::replace(&mut self.claims[index], reservation);
                match replaced.state {
                    State::Issued => budget.release(self.uncharge(replaced.size)),
                    State::Waiting(_)
                        if self.minimum == Some(replaced.size) && size > replaced.size =>
                    {
                        self.refresh_minimum();
                        return Ok(());
                    }
                    State::Waiting(_) => {}
                }
                index
            }
            Err(index) => {
                if self.claims.len() >= peer_limit {
                    return Err(Error::Capacity);
                }
                let capacity = if self.claims.capacity() == 0 {
                    self.claims.try_reserve_exact(1)
                } else {
                    self.claims.try_reserve(1)
                };
                capacity.map_err(|_| Error::Capacity)?;
                self.claims.insert(index, reservation);
                if index < self.waiting.end {
                    self.waiting.end += 1;
                }
                index
            }
        };
        self.waiting = if self.minimum.is_some() {
            self.waiting.start.min(index)..self.waiting.end.max(index + 1)
        } else {
            index..index + 1
        };
        self.minimum = Some(self.minimum.map_or(size, |minimum| minimum.min(size)));
        Ok(())
    }

    pub(super) fn solicit(
        &mut self,
        budget: &mut Budget,
        mut emit: impl FnMut(Response<'static>) -> Result<(), Error>,
    ) {
        let mut minimum_issued = false;
        for claim in &mut self.claims[self.waiting.clone()] {
            let State::Waiting(request_id) = claim.state else {
                continue;
            };
            let size = usize::from(claim.size);
            if size > budget.available {
                continue;
            }
            match emit(Response::SendReady {
                peer: claim.peer,
                request_id,
                size: claim.size,
            }) {
                Ok(()) => {
                    minimum_issued |= self.minimum == Some(claim.size);
                    claim.state = State::Issued;
                    self.issued_bytes += size;
                    budget.available -= size;
                }
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    // Allocation can recover even when queue and budget
                    // occupancy have not changed.
                    budget.retry();
                }
            }
        }
        while self.waiting.start < self.waiting.end
            && matches!(self.claims[self.waiting.start].state, State::Issued)
        {
            self.waiting.start += 1;
        }
        if minimum_issued {
            self.refresh_minimum();
        }
    }

    pub(super) fn for_send(&mut self, peer: &PeerId) -> Result<Option<Issued<'_>>, Error> {
        let Ok(index) = self.locate(peer) else {
            return Ok(None);
        };
        match self.claims[index].state {
            State::Waiting(_) => Err(Error::Malformed),
            State::Issued => Ok(Some(Issued {
                reservations: self,
                index,
            })),
        }
    }

    fn uncharge(&mut self, size: u16) -> usize {
        let size = usize::from(size);
        self.issued_bytes -= size;
        size
    }

    fn remove(&mut self, index: usize) -> Reservation {
        let removed = self.claims.remove(index);
        if index < self.waiting.start {
            self.waiting.start -= 1;
        }
        if index < self.waiting.end {
            self.waiting.end -= 1;
        }
        // Reuse one slot for sequential sends without retaining burst storage.
        if self.claims.is_empty() && self.claims.capacity() > 1 {
            self.claims = Vec::new();
        }
        removed
    }

    pub(super) fn cancel(&mut self, peer: &PeerId, budget: &mut Budget) {
        if let Ok(index) = self.locate(peer) {
            let removed = self.remove(index);
            match removed.state {
                State::Issued => budget.release(self.uncharge(removed.size)),
                State::Waiting(_) if self.minimum == Some(removed.size) => {
                    self.refresh_minimum();
                }
                State::Waiting(_) => {}
            }
        }
    }

    pub(super) fn retire(&mut self, budget: &mut Budget) {
        let retired = mem::take(self);
        budget.release(retired.issued_bytes);
    }
}

pub(super) struct Issued<'a> {
    reservations: &'a mut Reservations,
    index: usize,
}

impl Issued<'_> {
    pub(super) fn size(&self) -> usize {
        usize::from(self.reservations.claims[self.index].size)
    }

    /// Room for a queued body after replacing the original promised charge.
    pub(super) fn backing_limit(&self, budget: &Budget) -> usize {
        self.size() + budget.available
    }

    /// Complete the issued claim with a body admitted within `backing_limit`.
    /// Loopback keeps no plaintext in the submission queue and passes zero.
    pub(super) fn consume(self, budget: &mut Budget, retained: usize) {
        let removed = self.reservations.remove(self.index);
        let promised = self.reservations.uncharge(removed.size);
        if retained <= promised {
            budget.release(promised - retained);
        } else {
            budget.available -= retained - promised;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(peer: u8, size: u16, request_id: u16) -> Claim {
        Claim {
            peer: PeerId([peer; 32]),
            request_id,
            size,
        }
    }

    fn grant(requests: &mut Reservations, budget: &mut Budget) -> Vec<u16> {
        let mut granted = Vec::new();
        requests.solicit(budget, |reply| {
            if let Response::SendReady { request_id, .. } = reply {
                granted.push(request_id);
            }
            Ok(())
        });
        granted
    }

    #[test]
    fn partial_grants_keep_refused_and_unaffordable_requests_in_order() -> Result<(), Error> {
        let mut requests = Reservations::default();
        let mut budget = Budget::new(12);
        for peer in [5, 2, 4, 1, 3] {
            let size = if peer == 1 { 16 } else { 4 };
            requests.register(claim(peer, size, peer.into()), 5, &mut budget)?;
        }
        let mut attempts = Vec::new();
        requests.solicit(&mut budget, |reply| {
            let Response::SendReady { request_id, .. } = reply else {
                return Err(Error::Malformed);
            };
            attempts.push(request_id);
            match request_id {
                2 => Err(Error::Capacity),
                4 => Err(Error::WouldBlock),
                _ => Ok(()),
            }
        });
        assert_eq!(attempts, [2, 3, 4]);
        assert!(budget.begin_retry());
        assert_eq!(budget.available, 8);
        assert!(matches!(
            requests.for_send(&PeerId([2; 32])),
            Err(Error::Malformed)
        ));
        requests.register(claim(2, 8, 22), 5, &mut budget)?;
        requests.cancel(&PeerId([1; 32]), &mut budget);
        requests.register(claim(6, 2, 6), 5, &mut budget)?;
        assert_eq!(requests.minimum_waiting_size(), Some(2));
        requests.register(claim(6, 6, 66), 5, &mut budget)?;
        assert_eq!(requests.minimum_waiting_size(), Some(4));
        assert_eq!(grant(&mut requests, &mut budget), [22]);
        assert_eq!(budget.available, 0);
        requests.cancel(&PeerId([2; 32]), &mut budget);
        assert_eq!(grant(&mut requests, &mut budget), [4, 5]);
        assert_eq!(requests.minimum_waiting_size(), Some(6));
        requests.retire(&mut budget);
        assert_eq!(budget.available, 12);
        Ok(())
    }

    #[test]
    fn replacement_and_consumption_release_only_the_original_charge() -> Result<(), Error> {
        let mut requests = Reservations::default();
        let mut budget = Budget::new(16);
        for peer in [2, 4, 6] {
            requests.register(claim(peer, 4, peer.into()), 3, &mut budget)?;
        }
        assert_eq!(grant(&mut requests, &mut budget), [2, 4, 6]);
        assert_eq!(
            requests.register(claim(1, 1, 1), 3, &mut budget),
            Err(Error::Capacity)
        );
        requests.register(claim(4, 8, 0), 3, &mut budget)?;
        assert_eq!(budget.available, 8);
        requests.cancel(&PeerId([2; 32]), &mut budget);
        requests.register(claim(1, 4, u16::MAX), 3, &mut budget)?;
        assert_eq!(grant(&mut requests, &mut budget), [u16::MAX, 0]);
        assert_eq!(requests.minimum_waiting_size(), None);
        let issued = requests
            .for_send(&PeerId([4; 32]))?
            .ok_or(Error::NotReady)?;
        assert_eq!(issued.backing_limit(&budget), 8);
        issued.consume(&mut budget, 3);
        assert_eq!(budget.available, 5);
        assert!(requests.for_send(&PeerId([4; 32]))?.is_none());
        requests.retire(&mut budget);
        assert_eq!(budget.available, 13);
        Ok(())
    }
}
