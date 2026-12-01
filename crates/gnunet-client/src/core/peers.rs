//! Stable peer generations and the request frontiers retained on one CORE MQ.

use super::{ConnectionEpoch, Error, Instance, PeerClass, PeerId, SendSlot};

/// Stable coordinate in the original client's peer table.
/// A coordinate can be reused. Validate the full peer handle before use.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerSlot(u32);

impl PeerSlot {
    /// Zero-based index in the client that announced the peer.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PeerAllocation {
    pub(super) epoch: u64,
    slot: PeerSlot,
    generation: u64,
}

/// Current peer generation, including the local loopback peer from INIT_REPLY.
/// Equality follows the original client, connection epoch and allocation.
#[derive(Clone, Copy, Debug)]
pub struct Peer<'a> {
    owner: &'a Instance,
    pub(super) allocation: PeerAllocation,
    identity: PeerId,
    class: PeerClass,
}

impl PartialEq for Peer<'_> {
    fn eq(&self, other: &Self) -> bool {
        ::core::ptr::eq(self.owner, other.owner) && self.allocation == other.allocation
    }
}

impl Eq for Peer<'_> {}

impl<'a> Peer<'a> {
    /// Official identity from the actual service notification.
    #[must_use]
    pub const fn identity(self) -> PeerId {
        self.identity
    }

    /// Informational peer class.
    #[must_use]
    pub const fn class(self) -> PeerClass {
        self.class
    }

    /// Original local CORE service connection that announced this peer.
    #[must_use]
    pub const fn epoch(self) -> ConnectionEpoch<'a> {
        ConnectionEpoch {
            owner: self.owner,
            value: self.allocation.epoch,
        }
    }

    /// Stable metadata coordinate. It is not an authorization token.
    #[must_use]
    pub const fn slot(self) -> PeerSlot {
        self.allocation.slot
    }

    pub(super) fn on(&self, epoch: ConnectionEpoch<'_>) -> bool {
        ::core::ptr::eq(self.owner, epoch.owner) && self.allocation.epoch == epoch.value
    }
}

#[derive(Clone, Copy, Default)]
struct Frontier {
    issued: u64,
    received: u64,
}

impl Frontier {
    fn next(self) -> Result<u64, Error> {
        let serial = self.issued.checked_add(1).ok_or(Error::Capacity)?;
        // Outstanding requests must occupy less than one full wire-ID cycle.
        if serial - self.received > u64::from(u16::MAX) {
            return Err(Error::WouldBlock);
        }
        Ok(serial)
    }

    fn reply(self, request_id: u16) -> Option<u64> {
        let distance = u64::from((self.issued as u16).wrapping_sub(request_id));
        let serial = self.issued.saturating_sub(distance);
        (serial > self.received).then_some(serial)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Connected {
    class: PeerClass,
    frontier: Frontier,
    active: Option<SendSlot>,
}

impl Connected {
    pub(super) fn next_request(&self) -> Result<u64, Error> {
        if self.active.is_some() {
            return Err(Error::WouldBlock);
        }
        self.frontier.next()
    }

    pub(super) fn admit(&mut self, serial: u64, slot: SendSlot) {
        self.frontier.issued = serial;
        self.active = Some(slot);
    }
}

enum State {
    Vacant,
    Connected(Connected),
    Dormant(Frontier),
    Lost { epoch: u64, class: PeerClass },
}

struct Row {
    generation: u64,
    identity: PeerId,
    state: State,
}

impl Row {
    const EMPTY: Self = Self {
        generation: 0,
        identity: PeerId([0; 32]),
        state: State::Vacant,
    };

    fn allocation(&self, slot: PeerSlot, epoch: u64) -> PeerAllocation {
        PeerAllocation {
            epoch,
            slot,
            generation: self.generation,
        }
    }

    fn peer<'a>(&self, slot: PeerSlot, epoch: ConnectionEpoch<'a>, class: PeerClass) -> Peer<'a> {
        Peer {
            owner: epoch.owner,
            allocation: self.allocation(slot, epoch.value),
            identity: self.identity,
            class,
        }
    }
}

/// Names occupy an ordered prefix; reusable slots occupy the opposite end.
/// Lost notices retain their original rows outside both regions.
pub(super) struct Peers<const P: usize> {
    rows: [Row; P],
    order: [PeerSlot; P],
    names: usize,
    vacant_from: usize,
    next_lost: usize,
}

impl<const P: usize> Peers<P> {
    pub(super) fn new() -> Result<Self, Error> {
        if P == 0 || u32::try_from(P).is_err() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            rows: [const { Row::EMPTY }; P],
            order: core::array::from_fn(|index| PeerSlot(index as u32)),
            names: 0,
            vacant_from: 0,
            next_lost: P,
        })
    }

    fn search(&self, identity: PeerId) -> Result<usize, usize> {
        self.order[..self.names]
            .binary_search_by(|slot| self.rows[slot.index()].identity.cmp(&identity))
    }

    pub(super) fn peer<'a>(
        &self,
        epoch: ConnectionEpoch<'a>,
        identity: PeerId,
    ) -> Option<Peer<'a>> {
        let slot = self.order[self.search(identity).ok()?];
        let row = &self.rows[slot.index()];
        let State::Connected(live) = &row.state else {
            return None;
        };
        Some(row.peer(slot, epoch, live.class))
    }

    pub(super) fn live(&self, allocation: PeerAllocation) -> Option<(PeerId, &Connected)> {
        let row = self.rows.get(allocation.slot.index())?;
        let State::Connected(live) = &row.state else {
            return None;
        };
        (row.generation == allocation.generation).then_some((row.identity, live))
    }

    pub(super) fn live_mut(&mut self, allocation: PeerAllocation) -> Option<&mut Connected> {
        let row = self.rows.get_mut(allocation.slot.index())?;
        let State::Connected(live) = &mut row.state else {
            return None;
        };
        (row.generation == allocation.generation).then_some(live)
    }

    pub(super) fn remove_send(&mut self, allocation: PeerAllocation, send: SendSlot) {
        // A slot's peer generation keeps increasing even across new MQ epochs.
        if let Some(live) = self.live_mut(allocation)
            && live.active == Some(send)
        {
            live.active = None;
        }
    }

    pub(super) fn connect<'a>(
        &mut self,
        epoch: ConnectionEpoch<'a>,
        identity: PeerId,
        class: PeerClass,
    ) -> Result<Peer<'a>, Error> {
        let (slot, frontier, insert) = match self.search(identity) {
            Ok(at) => {
                let slot = self.order[at];
                let State::Dormant(frontier) = self.rows[slot.index()].state else {
                    return Err(Error::Malformed);
                };
                (slot, frontier, None)
            }
            Err(at) => (
                *self.order.get(self.vacant_from).ok_or(Error::Capacity)?,
                Frontier::default(),
                Some(at),
            ),
        };
        let row = &mut self.rows[slot.index()];
        let generation = row.generation.checked_add(1).ok_or(Error::Capacity)?;
        if let Some(at) = insert {
            self.order.copy_within(at..self.names, at + 1);
            self.order[at] = slot;
            self.names += 1;
            self.vacant_from += 1;
        }
        *row = Row {
            generation,
            identity,
            state: State::Connected(Connected {
                class,
                frontier,
                active: None,
            }),
        };
        Ok(row.peer(slot, epoch, class))
    }

    pub(super) fn entry(&mut self, identity: PeerId) -> Option<Entry<'_, P>> {
        let rank = self.search(identity).ok()?;
        Some(Entry {
            slot: self.order[rank],
            peers: self,
            rank,
        })
    }

    fn release(&mut self, slot: PeerSlot) {
        let row = &mut self.rows[slot.index()];
        row.state = State::Vacant;
        if row.generation != u64::MAX {
            self.vacant_from -= 1;
            self.order[self.vacant_from] = slot;
        }
    }

    fn release_name(&mut self, rank: usize, slot: PeerSlot) {
        self.order.copy_within(rank + 1..self.names, rank);
        self.names -= 1;
        self.release(slot);
    }

    pub(super) fn retire(&mut self, epoch: u64) {
        // Releasing rows can reuse their old index cells for vacancy entries.
        // Process from the end so it cannot overwrite an unread name entry.
        while self.names != 0 {
            self.names -= 1;
            let slot = self.order[self.names];
            let row = &mut self.rows[slot.index()];
            match row.state {
                State::Connected(live) => {
                    row.state = State::Lost {
                        epoch,
                        class: live.class,
                    };
                    self.next_lost = self.next_lost.min(slot.index());
                }
                State::Dormant(_) => self.release(slot),
                State::Vacant | State::Lost { .. } => {
                    debug_assert!(false, "a retained name must have an active frontier");
                }
            }
        }
    }

    pub(super) fn next_lost<'a>(&mut self, owner: &'a Instance) -> Option<Peer<'a>> {
        let next =
            self.rows[self.next_lost..]
                .iter()
                .enumerate()
                .find_map(|(offset, row)| match row.state {
                    State::Lost { epoch, class } => {
                        let slot = PeerSlot((self.next_lost + offset) as u32);
                        Some((
                            slot,
                            row.peer(
                                slot,
                                ConnectionEpoch {
                                    owner,
                                    value: epoch,
                                },
                                class,
                            ),
                        ))
                    }
                    _ => None,
                });
        self.next_lost = next.as_ref().map_or(P, |(slot, _)| slot.index() + 1);
        let (slot, peer) = next?;
        self.release(slot);
        Some(peer)
    }
}

/// One named row held across validation of a wire event and its commit.
pub(super) struct Entry<'p, const P: usize> {
    peers: &'p mut Peers<P>,
    slot: PeerSlot,
    rank: usize,
}

impl<const P: usize> Entry<'_, P> {
    fn row(&self) -> &Row {
        &self.peers.rows[self.slot.index()]
    }

    pub(super) fn peer<'a>(&self, epoch: ConnectionEpoch<'a>) -> Option<Peer<'a>> {
        let row = self.row();
        let State::Connected(live) = &row.state else {
            return None;
        };
        Some(row.peer(self.slot, epoch, live.class))
    }

    pub(super) fn active(&self, epoch: u64) -> Option<(SendSlot, PeerAllocation)> {
        let row = self.row();
        let State::Connected(live) = &row.state else {
            return None;
        };
        Some((live.active?, row.allocation(self.slot, epoch)))
    }

    pub(super) fn reply(&self, request_id: u16) -> Option<u64> {
        match self.row().state {
            State::Connected(live) => live.frontier.reply(request_id),
            State::Dormant(frontier) => frontier.reply(request_id),
            _ => None,
        }
    }

    pub(super) fn advance(self, serial: u64) {
        match &mut self.peers.rows[self.slot.index()].state {
            State::Connected(live) => live.frontier.received = serial,
            State::Dormant(frontier) if serial == frontier.issued => {
                self.peers.release_name(self.rank, self.slot);
            }
            State::Dormant(frontier) => frontier.received = serial,
            _ => debug_assert!(false, "READY requires an active frontier"),
        }
    }

    pub(super) fn disconnect(self) {
        let row = &mut self.peers.rows[self.slot.index()];
        let State::Connected(live) = row.state else {
            debug_assert!(false, "disconnect requires an announced peer");
            return;
        };
        if live.frontier.issued == live.frontier.received {
            self.peers.release_name(self.rank, self.slot);
        } else {
            row.state = State::Dormant(live.frontier);
        }
    }
}
