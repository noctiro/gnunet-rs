//! Original CORE peers and the native sends that keep their Book neighbors alive.

use super::{
    Binding, Source,
    types::{BudgetPhase, BudgetState},
};
use gnunet_cadet::connection::{Attempt, Frame, Neighbor};
use gnunet_core_client_host::{
    PayloadState, Peer, PeerSlot as CorePeerSlot, SendId, SendSlot as CoreSendSlot,
};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};

#[derive(Clone, Copy)]
enum PeerState<'book> {
    Waiting,
    Bound(NeighborBinding<'book>),
}

#[derive(Clone, Copy)]
struct NeighborBinding<'book> {
    neighbor: Neighbor<'book>,
    send: Option<CoreSendSlot>,
}

#[derive(Clone, Copy)]
pub(super) struct PeerRecord<'core, 'book> {
    pub(super) peer: Peer<'core>,
    state: PeerState<'book>,
}

impl<'core, 'book> PeerRecord<'core, 'book> {
    fn bound(&self) -> Option<&NeighborBinding<'book>> {
        match &self.state {
            PeerState::Waiting => None,
            PeerState::Bound(bound) => Some(bound),
        }
    }

    fn bound_mut(&mut self) -> Option<&mut NeighborBinding<'book>> {
        match &mut self.state {
            PeerState::Waiting => None,
            PeerState::Bound(bound) => Some(bound),
        }
    }

    pub(super) fn neighbor(&self) -> Option<Neighbor<'book>> {
        Some(self.bound()?.neighbor)
    }

    pub(super) fn source(&self) -> Option<Source<'core, 'book>> {
        Some(Source {
            peer: self.peer,
            neighbor: self.neighbor()?,
        })
    }

    pub(super) fn waiting(&self) -> bool {
        matches!(self.state, PeerState::Waiting)
    }

    pub(super) fn busy(&self) -> bool {
        self.bound().is_some_and(|bound| bound.send.is_some())
    }

    pub(super) fn attach(&mut self, neighbor: Neighbor<'book>) {
        debug_assert!(self.waiting(), "only an unbound peer can attach a neighbor");
        self.state = PeerState::Bound(NeighborBinding {
            neighbor,
            send: None,
        });
    }
}

/// Caller-owned metadata at the original current CORE peer coordinate.
#[derive(Clone, Copy)]
pub struct PeerSlot<'core, 'book> {
    record: Option<PeerRecord<'core, 'book>>,
}

impl PeerSlot<'_, '_> {
    /// Empty original-peer storage; no peer/Neighbor is authorized.
    #[must_use]
    pub const fn new() -> Self {
        Self { record: None }
    }
}

impl Default for PeerSlot<'_, '_> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
pub(super) enum SendFrame<'book> {
    Started(Attempt<'book>),
    StartRefused {
        frame: Frame<'book>,
        neighbor: Neighbor<'book>,
    },
}

impl<'book> SendFrame<'book> {
    fn neighbor(self) -> Neighbor<'book> {
        match self {
            Self::Started(attempt) => attempt.neighbor(),
            Self::StartRefused { neighbor, .. } => neighbor,
        }
    }
}

#[derive(Clone, Copy)]
enum Owner<'core> {
    Attached(CorePeerSlot),
    Detached(Peer<'core>),
}

#[derive(Clone, Copy)]
pub(super) struct SendRecord<'core, 'book> {
    owner: Owner<'core>,
    pub(super) send: SendId<'core>,
    frame: SendFrame<'book>,
    pub(super) written: u16,
    pub(super) total: u16,
    budget: Option<BudgetState>,
}

impl<'core, 'book> SendRecord<'core, 'book> {
    pub(super) fn frame(&self) -> Frame<'book> {
        match self.frame {
            SendFrame::Started(attempt) => attempt.frame(),
            SendFrame::StartRefused { frame, .. } => frame,
        }
    }

    pub(super) fn detached(&self) -> bool {
        matches!(self.owner, Owner::Detached(_))
    }

    pub(super) fn binding(&self, source: Source<'core, 'book>) -> Option<Binding<'core, 'book>> {
        let SendFrame::Started(attempt) = self.frame else {
            return None;
        };
        Some(Binding {
            peer: source.peer,
            send: self.send,
            attempt,
        })
    }

    pub(super) fn payload_cursor(
        &self,
        source: Source<'core, 'book>,
        payload: PayloadState<'core>,
    ) -> Result<u16, Error> {
        let written = u16::try_from(payload.written()).map_err(|_| Error::Authentication)?;
        if payload.epoch() != source.epoch()
            || payload.peer() != source.peer
            || payload.send() != self.send
            || payload.frame_bytes() != usize::from(self.total)
            || written < self.written
            || written > self.total
        {
            return Err(Error::Authentication);
        }
        Ok(written)
    }
}

/// Caller-owned bounded original SendId/Frame/Attempt correlation storage.
#[derive(Clone, Copy)]
pub struct SendSlot<'core, 'book> {
    record: Option<SendRecord<'core, 'book>>,
    deadline: Cell,
}

impl SendSlot<'_, '_> {
    /// Empty original-send metadata; no operation is admitted.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            record: None,
            deadline: Cell::EMPTY,
        }
    }
}

impl Default for SendSlot<'_, '_> {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct SendClaim<'slot, 'core, 'book> {
    bound: &'slot mut NeighborBinding<'book>,
    peer_slot: CorePeerSlot,
    rows: &'slot mut [SendSlot<'core, 'book>],
    deadlines: &'slot mut Heap,
}

impl<'core, 'book> SendClaim<'_, 'core, 'book> {
    pub(super) fn record(
        self,
        send: SendId<'core>,
        frame: SendFrame<'book>,
        total: u16,
        budget: Option<BudgetState>,
    ) {
        // The bridge owns the only native client and settles its matching
        // metadata before submitting further work. Both use the same limit.
        let index = send.slot().index();
        debug_assert!(self.rows[index].record.is_none());
        debug_assert_eq!(frame.neighbor(), self.bound.neighbor);
        self.rows[index].record = Some(SendRecord {
            owner: Owner::Attached(self.peer_slot),
            send,
            frame,
            written: 0,
            total,
            budget,
        });
        self.bound.send = Some(send.slot());
        if budget.is_some() {
            update_deadline(self.deadlines, self.rows, index);
        }
    }
}

fn update_deadline(heap: &mut Heap, rows: &mut [SendSlot<'_, '_>], index: usize) {
    heap.update(
        rows,
        index,
        |row| &mut row.deadline,
        |row, _| row.record.as_ref()?.budget.map(BudgetState::next_deadline),
    );
}

/// Current peers follow the CORE table; detached sends retain their own peer.
pub(super) struct Bindings<'core, 'book, 'slots> {
    peers: &'slots mut [PeerSlot<'core, 'book>],
    sends: &'slots mut [SendSlot<'core, 'book>],
    deadlines: Heap,
}

impl<'core, 'book, 'slots> Bindings<'core, 'book, 'slots> {
    pub(super) fn new(
        peers: &'slots mut [PeerSlot<'core, 'book>],
        sends: &'slots mut [SendSlot<'core, 'book>],
        peer_limit: usize,
        send_limit: usize,
    ) -> Result<Self, Error> {
        let peers = peers.get_mut(..peer_limit).ok_or(Error::Capacity)?;
        let sends = sends.get_mut(..send_limit).ok_or(Error::Capacity)?;
        u32::try_from(send_limit).map_err(|_| Error::Capacity)?;
        if peers.iter().any(|p| p.record.is_some()) || sends.iter().any(|s| s.record.is_some()) {
            return Err(Error::Capacity);
        }
        sends.fill(SendSlot::new());
        Ok(Self {
            peers,
            sends,
            deadlines: Heap::default(),
        })
    }

    pub(super) fn sources(&self) -> impl Iterator<Item = Source<'core, 'book>> {
        self.peers
            .iter()
            .filter_map(|slot| slot.record.as_ref()?.source())
    }

    pub(super) fn peer_capacity(&self) -> usize {
        self.peers.len()
    }

    pub(super) fn waiting_at(&self, index: usize) -> Option<Peer<'core>> {
        let record = self.peers.get(index)?.record.as_ref()?;
        record.waiting().then_some(record.peer)
    }

    pub(super) fn peer(&self, peer: Peer<'core>) -> Option<&PeerRecord<'core, 'book>> {
        self.peers
            .get(peer.slot().index())?
            .record
            .as_ref()
            .filter(|original| original.peer == peer)
    }

    pub(super) fn peer_mut(
        &mut self,
        peer: Peer<'core>,
    ) -> Result<&mut PeerRecord<'core, 'book>, Error> {
        self.peers
            .get_mut(peer.slot().index())
            .and_then(|slot| slot.record.as_mut())
            .filter(|original| original.peer == peer)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn add_peer(&mut self, peer: Peer<'core>) -> Result<(), Error> {
        let row = self
            .peers
            .get_mut(peer.slot().index())
            .ok_or(Error::Capacity)?;
        if row.record.is_some() {
            return Err(Error::Conflict);
        }
        row.record = Some(PeerRecord {
            peer,
            state: PeerState::Waiting,
        });
        Ok(())
    }

    pub(super) fn remove_peer(&mut self, peer: Peer<'core>) -> Result<(), Error> {
        if self.peer(peer).ok_or(Error::StaleGeneration)?.busy() {
            return Err(Error::WouldBlock);
        }
        self.peers[peer.slot().index()].record = None;
        Ok(())
    }

    /// Release the CORE coordinate while its original native send still drains.
    pub(super) fn detach_send(&mut self, peer: Peer<'core>) -> Result<bool, Error> {
        let row = self
            .peers
            .get_mut(peer.slot().index())
            .ok_or(Error::StaleGeneration)?;
        let record = row
            .record
            .as_ref()
            .filter(|record| record.peer == peer)
            .ok_or(Error::StaleGeneration)?;
        let Some(bound) = record.bound() else {
            return Ok(false);
        };
        let Some(slot) = bound.send else {
            return Ok(false);
        };
        let send = self
            .sends
            .get_mut(slot.index())
            .and_then(|row| row.record.as_mut())
            .filter(|send| {
                matches!(send.owner, Owner::Attached(original) if original == peer.slot())
                    && send.send.slot() == slot
                    && send.frame.neighbor() == bound.neighbor
            })
            .ok_or(Error::StaleGeneration)?;
        send.owner = Owner::Detached(peer);
        row.record = None;
        Ok(true)
    }

    pub(super) fn sends(&self) -> impl Iterator<Item = &SendRecord<'core, 'book>> {
        self.sends.iter().filter_map(|slot| slot.record.as_ref())
    }

    pub(super) fn next_budget(&self) -> Option<(SendId<'core>, BudgetState)> {
        let slot = self.deadlines.first(self.sends, |row| &row.deadline)?;
        let original = self.sends[slot].record.as_ref()?;
        Some((original.send, original.budget?))
    }

    pub(super) fn cancel_create(
        &self,
        attempt: Attempt<'book>,
    ) -> Result<Option<SendId<'core>>, Error> {
        let original = self
            .sends()
            .find(|record| matches!(record.frame, SendFrame::Started(active) if active == attempt))
            .ok_or(Error::StaleGeneration)?;
        let budget = original.budget.ok_or(Error::StaleGeneration)?;
        Ok((budget.phase == BudgetPhase::Active).then_some(original.send))
    }

    pub(super) fn begin_drain(&mut self, send: SendId<'core>) -> Result<BudgetState, Error> {
        let budget = self
            .send_mut(send)?
            .budget
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        if budget.phase != BudgetPhase::Active {
            return Err(Error::Conflict);
        }
        budget.phase = BudgetPhase::Draining;
        let budget = *budget;
        update_deadline(&mut self.deadlines, self.sends, send.slot().index());
        Ok(budget)
    }

    pub(super) fn claim_send(
        &mut self,
        peer: Peer<'core>,
    ) -> Result<SendClaim<'_, 'core, 'book>, Error> {
        let bound = self
            .peers
            .get_mut(peer.slot().index())
            .and_then(|slot| slot.record.as_mut())
            .filter(|original| original.peer == peer)
            .and_then(PeerRecord::bound_mut)
            .ok_or(Error::StaleGeneration)?;
        if bound.send.is_some() {
            return Err(Error::WouldBlock);
        }
        Ok(SendClaim {
            bound,
            peer_slot: peer.slot(),
            rows: self.sends,
            deadlines: &mut self.deadlines,
        })
    }

    pub(super) fn send(&self, send: SendId<'core>) -> Result<&SendRecord<'core, 'book>, Error> {
        self.sends
            .get(send.slot().index())
            .and_then(|row| row.record.as_ref())
            .filter(|original| original.send == send)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn send_mut(
        &mut self,
        send: SendId<'core>,
    ) -> Result<&mut SendRecord<'core, 'book>, Error> {
        self.sends
            .get_mut(send.slot().index())
            .and_then(|row| row.record.as_mut())
            .filter(|original| original.send == send)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn original(
        &self,
        send: SendId<'core>,
    ) -> Result<(&SendRecord<'core, 'book>, Source<'core, 'book>), Error> {
        let original = self.send(send)?;
        let neighbor = original.frame.neighbor();
        let peer = match original.owner {
            Owner::Detached(peer) => peer,
            Owner::Attached(slot) => {
                let record = self
                    .peers
                    .get(slot.index())
                    .and_then(|row| row.record.as_ref())
                    .ok_or(Error::StaleGeneration)?;
                let bound = record.bound().ok_or(Error::StaleGeneration)?;
                if bound.send != Some(send.slot()) || bound.neighbor != neighbor {
                    return Err(Error::StaleGeneration);
                }
                record.peer
            }
        };
        Ok((original, Source { peer, neighbor }))
    }

    pub(super) fn release_send(&mut self, send: SendId<'core>) -> Result<(), Error> {
        let (original, source) = self.original(send)?;
        let timed = original.budget.is_some();
        let index = send.slot().index();
        if !original.detached() {
            self.peer_mut(source.peer)?
                .bound_mut()
                .ok_or(Error::StaleGeneration)?
                .send = None;
        }
        self.sends[index].record = None;
        if timed {
            update_deadline(&mut self.deadlines, self.sends, index);
        }
        Ok(())
    }
}
