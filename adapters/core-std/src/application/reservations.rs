//! SEND_REQUEST ownership and the shared plaintext byte budget.

use gnunet_types::Error;
use gnunet_wire::official::core::{PeerId, Response};
use std::mem;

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

#[derive(Default)]
pub(super) struct Reservations {
    // Waiting and issued claims occupy two separate, peer-ordered ranges of
    // one allocation. A peer is present in at most one range.
    claims: Vec<Claim>,
    waiting: usize,
    minimum: Option<u16>,
    issued_bytes: usize,
}

impl Reservations {
    pub(super) const fn minimum_waiting_size(&self) -> Option<u16> {
        self.minimum
    }

    fn include_size(&mut self, size: u16) {
        self.minimum = Some(self.minimum.map_or(size, |minimum| minimum.min(size)));
    }

    fn recalculate_minimum(&mut self) {
        self.minimum = self.claims[..self.waiting]
            .iter()
            .map(|claim| claim.size)
            .min();
    }

    fn locate_waiter(&self, peer: &PeerId) -> Result<usize, usize> {
        self.claims[..self.waiting].binary_search_by(|claim| claim.peer.cmp(peer))
    }

    fn locate_issued(&self, peer: &PeerId) -> Option<usize> {
        self.claims[self.waiting..]
            .binary_search_by(|claim| claim.peer.cmp(peer))
            .ok()
            .map(|index| index + self.waiting)
    }

    pub(super) fn register(
        &mut self,
        claim: Claim,
        peer_limit: usize,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        let insert_at = match self.locate_waiter(&claim.peer) {
            Ok(index) => {
                let size = claim.size;
                let replaced = mem::replace(&mut self.claims[index], claim);
                if self.minimum == Some(replaced.size) && size > replaced.size {
                    self.recalculate_minimum();
                } else {
                    self.include_size(size);
                }
                return Ok(());
            }
            Err(index) => index,
        };
        if let Some(index) = self.locate_issued(&claim.peer) {
            budget.release(self.remove_issued(index));
        } else {
            if self.claims.len() >= peer_limit {
                return Err(Error::Capacity);
            }
            let capacity = if self.claims.capacity() == 0 {
                self.claims.try_reserve_exact(1)
            } else {
                self.claims.try_reserve(1)
            };
            capacity.map_err(|_| Error::Capacity)?;
        }
        self.include_size(claim.size);
        self.claims.insert(insert_at, claim);
        self.waiting += 1;
        Ok(())
    }

    pub(super) fn solicit(
        &mut self,
        budget: &mut Budget,
        mut emit: impl FnMut(Response<'static>) -> Result<(), Error>,
    ) {
        let mut index = 0;
        let mut minimum_issued = false;
        while index < self.waiting {
            let claim = &self.claims[index];
            let size = usize::from(claim.size);
            if size > budget.available {
                index += 1;
                continue;
            }
            match emit(Response::SendReady {
                peer: claim.peer,
                request_id: claim.request_id,
                size: claim.size,
            }) {
                Ok(()) => {
                    let claim = self.claims.remove(index);
                    self.waiting -= 1;
                    minimum_issued |= self.minimum == Some(claim.size);
                    let ordered = self.claims[self.waiting..]
                        .partition_point(|issued| issued.peer < claim.peer);
                    self.claims.insert(self.waiting + ordered, claim);
                    self.issued_bytes += size;
                    budget.available -= size;
                }
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    // Allocation can recover even when queue and budget
                    // occupancy have not changed.
                    budget.retry();
                    index += 1;
                }
            }
        }
        if minimum_issued {
            self.recalculate_minimum();
        }
    }

    pub(super) fn for_send(&mut self, peer: &PeerId) -> Result<Option<Issued<'_>>, Error> {
        if let Some(index) = self.locate_issued(peer) {
            return Ok(Some(Issued {
                reservations: self,
                index,
            }));
        }
        if self.locate_waiter(peer).is_ok() {
            return Err(Error::Malformed);
        }
        Ok(None)
    }

    fn remove_issued(&mut self, index: usize) -> usize {
        let size = usize::from(self.claims.remove(index).size);
        self.issued_bytes -= size;
        size
    }

    fn release_idle_storage(&mut self) {
        // Reuse one slot for sequential sends without retaining burst storage.
        if self.claims.is_empty() && self.claims.capacity() > 1 {
            self.claims = Vec::new();
        }
    }

    pub(super) fn cancel(&mut self, peer: &PeerId, budget: &mut Budget) {
        if let Some(index) = self.locate_issued(peer) {
            budget.release(self.remove_issued(index));
        } else if let Ok(index) = self.locate_waiter(peer) {
            let removed = self.claims.remove(index);
            self.waiting -= 1;
            if self.minimum == Some(removed.size) {
                self.recalculate_minimum();
            }
        } else {
            return;
        }
        self.release_idle_storage();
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
        let promised = self.reservations.remove_issued(self.index);
        self.reservations.release_idle_storage();
        if retained <= promised {
            budget.release(promised - retained);
        } else {
            budget.available -= retained - promised;
        }
    }
}
