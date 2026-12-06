//! Bounded direct-IP endpoint lookup and generation retirement.

use super::{DisconnectReason, Error, Fault, Instance, Peer, PeerEndpoint, PeerIdentity};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    New,
    Announced,
    Retiring(DisconnectReason),
}

pub(super) struct Target<'id> {
    pub(super) peer: Peer<'id>,
    pub(super) preferred: bool,
    pub(super) touched: u64,
    state: State,
}

impl Target<'_> {
    pub(super) fn retirement(&self) -> Option<DisconnectReason> {
        match self.state {
            State::Retiring(reason) => Some(reason),
            State::New | State::Announced => None,
        }
    }
}

pub(super) struct Targets<'id> {
    rows: Vec<Target<'id>>,
    limit: usize,
    pending: usize,
    retiring: usize,
}

impl<'id> Targets<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Target<'id>>(limit)?;
        Ok(Self {
            rows: Vec::new(),
            limit,
            pending: 0,
            retiring: 0,
        })
    }

    pub(super) fn locate(&self, endpoint: PeerEndpoint) -> Result<usize, usize> {
        self.rows
            .binary_search_by_key(&endpoint, |row| row.peer.endpoint)
    }

    pub(super) fn find_generation(&self, peer: Peer<'id>) -> Result<usize, Fault> {
        let index = self
            .locate(peer.endpoint)
            .map_err(|_| Fault::StaleGeneration)?;
        (self.rows[index].peer == peer)
            .then_some(index)
            .ok_or(Fault::StaleGeneration)
    }

    pub(super) fn get(&self, index: usize) -> &Target<'id> {
        &self.rows[index]
    }

    pub(super) fn get_mut(&mut self, index: usize) -> &mut Target<'id> {
        &mut self.rows[index]
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Target<'id>> {
        self.rows.iter()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.len() == self.limit
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn has_retirement(&self) -> bool {
        self.retiring != 0
    }

    pub(super) fn insert(
        &mut self,
        instance: &'id Instance,
        identity: PeerIdentity,
        endpoint: PeerEndpoint,
    ) -> Result<usize, Error> {
        let index = self.locate(endpoint).err().ok_or(Fault::Conflict)?;
        try_reserve_bounded(&mut self.rows, self.limit, 1)?;
        let serial = instance.next()?;
        self.rows.insert(
            index,
            Target {
                peer: Peer {
                    instance,
                    serial,
                    identity,
                    endpoint,
                },
                preferred: false,
                touched: serial,
                state: State::New,
            },
        );
        self.pending += 1;
        Ok(index)
    }

    pub(super) fn eviction_candidate(&self) -> Option<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, target)| target.retirement().is_none())
            .min_by_key(|(_, target)| (target.preferred, target.touched))
            .map(|(index, _)| index)
    }

    pub(super) fn announce(&mut self, index: usize) -> bool {
        let state = &mut self.rows[index].state;
        if *state != State::New {
            return false;
        }
        *state = State::Announced;
        self.pending -= 1;
        true
    }

    pub(super) fn announce_next(&mut self) -> Option<Peer<'id>> {
        if self.pending == 0 {
            return None;
        }
        // Endpoints are stored by address; unsolicited events keep their
        // original admission order independently of address order.
        let index = self.oldest(|state| state == State::New)?;
        self.announce(index).then(|| self.rows[index].peer)
    }

    pub(super) fn retire(&mut self, index: usize, reason: DisconnectReason) {
        let state = &mut self.rows[index].state;
        match *state {
            State::New => self.pending -= 1,
            State::Announced => (),
            State::Retiring(_) => return,
        }
        *state = State::Retiring(reason);
        self.retiring += 1;
    }

    pub(super) fn retire_where(
        &mut self,
        reason: DisconnectReason,
        matches: impl Fn(PeerEndpoint) -> bool,
    ) {
        for index in 0..self.rows.len() {
            if matches(self.rows[index].peer.endpoint) {
                self.retire(index, reason);
            }
        }
    }

    pub(super) fn pop_retired(&mut self) -> Option<(Peer<'id>, DisconnectReason)> {
        if !self.has_retirement() {
            return None;
        }
        let index = self.oldest(|state| matches!(state, State::Retiring(_)))?;
        let reason = self.rows[index].retirement()?;
        let target = self.rows.remove(index);
        self.retiring -= 1;
        reclaim_sparse(&mut self.rows);
        Some((target.peer, reason))
    }

    fn oldest(&self, matches: impl Fn(State) -> bool) -> Option<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, target)| matches(target.state))
            .min_by_key(|(_, target)| target.peer.serial)
            .map(|(index, _)| index)
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.rows.capacity()
    }
}
