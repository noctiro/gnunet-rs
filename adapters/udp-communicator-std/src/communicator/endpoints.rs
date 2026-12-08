//! Endpoint admission and lookup on the current TRANSPORT source.
use super::{
    IpFamily, PeerTarget, Slot, Slots, TxPolicy, frozen,
    liveness::{Deadlines, LastActivity},
    transport::{self, AddressText, Queue},
};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_service_runtime::framing::{Budget, OwnedFrame};
use gnunet_types::Error;
use gnunet_udp_communicator_core::{
    PeerId,
    send::{Grant, Sender},
    wire::Ack,
};
use std::{io, net::SocketAddr, num::NonZeroU64, ops::Range};

mod queues;
mod withdrawals;
use queues::{QueueIds, Reservation};
use withdrawals::Withdrawals;

#[derive(Clone, Copy)]
pub(super) struct Path {
    pub(super) peer: PeerId,
    pub(super) target: PeerTarget,
    pub(super) socket: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Queues {
    pub(super) source: u64,
    pub(super) kx: u32,
    pub(super) boxed: Option<u32>,
}

impl Queues {
    pub(super) fn downs(self) -> QueueDowns {
        if self.boxed.is_some() {
            QueueDowns::KxAndBox
        } else {
            QueueDowns::Kx
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum QueueDowns {
    Kx,
    KxAndBox,
}

impl QueueDowns {
    pub(super) const fn fits(self, room: Budget) -> bool {
        let frames = match self {
            Self::Kx => 1,
            Self::KxAndBox => 2,
        };
        frames <= room.frames && frames * transport::QUEUE_DOWN_BYTES <= room.bytes
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Live,
    Retiring,
    WaitingForDowns(QueueDowns),
}

pub(super) struct Endpoint {
    target: PeerTarget,
    socket: usize,
    generation: u64,
    network: u32,
    queues: Queues,
    pub(super) sender: Sender,
    last_ack: u64,
    phase: Phase,
}

impl Endpoint {
    pub(super) const fn native_target(&self) -> PeerTarget {
        self.target
    }

    pub(super) fn target(&self) -> SocketAddr {
        self.native_target().address()
    }

    pub(super) fn socket(&self) -> usize {
        self.socket
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn queues(&self) -> Queues {
        self.queues
    }

    pub(super) fn is_retiring(&self) -> bool {
        !matches!(self.phase, Phase::Live)
    }

    pub(super) fn queue(&self, id: u32, length: u64, boxed: bool) -> Result<Queue, Error> {
        Ok(Queue {
            id,
            peer: self.sender.peer(),
            network: self.network,
            mtu: u32::try_from(if boxed {
                self.sender.boxed_mtu()
            } else {
                self.sender.initial_mtu()
            })
            .map_err(|_| Error::TooLarge)?,
            length,
            priority: u32::from(boxed),
        })
    }
}

impl LastActivity for Endpoint {
    fn last_activity(&self) -> u64 {
        self.last_ack
    }
}

#[derive(Debug)]
pub(super) enum EndpointPlanError {
    Protocol(Error),
    Classification(io::Error),
}

impl From<Error> for EndpointPlanError {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

impl std::fmt::Display for EndpointPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UDP endpoint preparation: {self:?}")
    }
}

impl std::error::Error for EndpointPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Protocol(error) => error,
            Self::Classification(error) => error,
        })
    }
}

pub(super) struct EndpointPlan {
    pub(super) frame: OwnedFrame,
    pub(super) insert: InsertEndpoint,
}

impl EndpointPlan {
    pub(super) fn lease(&self) -> crate::discovery::validation::QueueLease {
        crate::discovery::validation::QueueLease {
            slot: self.insert.slot,
            generation: self.insert.endpoint.generation,
        }
    }
}

pub(super) struct InsertEndpoint {
    endpoint: Endpoint,
    ids: Reservation,
    slot: Slot,
}

#[expect(
    clippy::large_enum_variant,
    reason = "Keep preflight inline so a new endpoint does not require a box allocation"
)]
pub(super) enum EndpointAdmission {
    Live,
    Retiring,
    New(EndpointPlan),
}

impl EndpointAdmission {
    pub(super) fn existing(endpoint: &Endpoint) -> Self {
        if endpoint.is_retiring() {
            Self::Retiring
        } else {
            Self::Live
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct EndpointContext {
    pub(super) local: PeerId,
    pub(super) transmit: TxPolicy,
    pub(super) now: u64,
    pub(super) source: u64,
}

struct PeerSlot {
    prefix: u32,
    slot: Slot,
}

impl PeerSlot {
    const fn prefix(peer: &PeerId) -> u32 {
        u32::from_be_bytes(peer.as_chunks::<4>().0[0])
    }
}

pub(super) struct RemovedEndpoint {
    pub(super) endpoint: Endpoint,
    pub(super) last_for_peer: bool,
}

pub(super) struct QueuePlan {
    slot: Slot,
    queues: Queues,
    ids: Reservation,
}

pub(super) struct QueueGrant {
    pub(super) frame: OwnedFrame,
    pub(super) new_queue: Option<QueuePlan>,
}

impl QueuePlan {
    pub(super) fn queues(&self) -> Queues {
        self.queues
    }
}

/// Index only owned rows. Retiring rows keep their contact identity until
/// teardown. Only QIDs on the attached source are indexed for SEND.
pub(super) struct Endpoints {
    rows: Slots<Endpoint>,
    deadlines: Deadlines,
    withdrawals: Withdrawals,
    by_peer: Vec<PeerSlot>,
    queue_ids: QueueIds,
    limit: usize,
    generation: u64,
}

impl Endpoints {
    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    pub(super) fn new(limit: usize, lifetime: NonZeroU64) -> Result<Self, Error> {
        let queues = limit
            .checked_mul(2)
            .filter(|&n| u32::try_from(n).is_ok())
            .ok_or(Error::Capacity)?;
        validate_array_capacity::<PeerSlot>(limit)?;
        Ok(Self {
            rows: Slots::new(limit)?,
            deadlines: Deadlines::new(limit, lifetime)?,
            withdrawals: Withdrawals::new(limit)?,
            by_peer: Vec::new(),
            queue_ids: QueueIds::new(queues)?,
            limit,
            generation: 0,
        })
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(test)]
    pub(super) fn next_qid(&self) -> u32 {
        self.queue_ids.next()
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&Endpoint> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: Slot) -> Option<&mut Endpoint> {
        self.rows.get_mut(slot)
    }

    pub(super) fn ordered_from(&self, offset: usize) -> impl Iterator<Item = (Slot, &Endpoint)> {
        self.rows.ordered_from(offset)
    }

    pub(super) fn begin_shutdown(&mut self) {
        self.deadlines.stop();
        // SEND admission is closed. The route rows retain the actual QIDs for DOWN.
        self.queue_ids.release_storage();
    }

    pub(super) fn next_wakeup(&self) -> Option<u64> {
        self.deadlines.next_wakeup()
    }

    pub(super) fn advance_liveness(&mut self, now: u64) {
        self.deadlines.advance(&self.rows, now);
    }

    pub(super) fn expired_from(&self, offset: usize) -> Option<Slot> {
        self.withdrawable_from(offset, None)
    }

    pub(super) fn has_blocked_withdrawals(&self) -> bool {
        !self.withdrawals.is_empty()
    }

    pub(super) fn ready_from(&self, offset: usize) -> Option<Slot> {
        self.deadlines.due_from(offset)
    }

    pub(super) fn withdrawable_from(&self, offset: usize, room: Option<Budget>) -> Option<Slot> {
        [
            self.ready_from(offset),
            self.withdrawals.first_from(offset, room),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(super) fn closing_from(&self, range: Range<usize>, room: Budget) -> Option<Slot> {
        // With no new admissions during close, each unclassified route either
        // retires or joins the withdrawal index. Once only parked rows remain,
        // a blocked poll need not look at any endpoint.
        if self.rows.len() == self.withdrawals.len() {
            return self
                .withdrawals
                .first_from(range.start, Some(room))
                .filter(|slot| slot.offset() < range.end);
        }
        self.rows
            .ordered_from(range.start)
            .take_while(|(slot, _)| slot.offset() < range.end)
            .find_map(|(slot, endpoint)| match endpoint.phase {
                Phase::WaitingForDowns(downs) if !downs.fits(room) => None,
                _ => Some(slot),
            })
    }

    pub(super) fn live_at(&self, endpoint: &Endpoint, now: u64) -> bool {
        !endpoint.is_retiring() && !self.deadlines.reached(endpoint, now)
    }

    pub(super) fn mark_retiring(&mut self, slot: Slot) -> Result<(), Error> {
        let endpoint = self.rows.get_mut(slot).ok_or(Error::Stale)?;
        if matches!(endpoint.phase, Phase::Live) {
            endpoint.phase = Phase::Retiring;
            self.deadlines.mark_due(&self.rows, slot);
        }
        Ok(())
    }

    /// Revoke only the original endpoint, never the replacement in a reused
    /// packed slot. This transition performs no allocation or native I/O.
    pub(super) fn retire_lease(&mut self, lease: crate::discovery::validation::QueueLease) {
        if let Some(endpoint) = self.rows.get_mut(lease.slot)
            && endpoint.generation == lease.generation
            && matches!(endpoint.phase, Phase::Live)
        {
            endpoint.phase = Phase::Retiring;
            self.deadlines.mark_due(&self.rows, lease.slot);
        }
    }

    pub(super) fn block_withdrawal(&mut self, slot: Slot) -> Result<(), Error> {
        let endpoint = self.rows.get_mut(slot).ok_or(Error::Stale)?;
        if !matches!(endpoint.phase, Phase::WaitingForDowns(_)) {
            let downs = endpoint.queues.downs();
            endpoint.phase = Phase::WaitingForDowns(downs);
            self.deadlines.disarm(&self.rows, slot);
            self.withdrawals.insert(slot, downs);
        }
        Ok(())
    }

    fn peer_start(&self, peer: &PeerId, offset: usize) -> usize {
        let prefix = PeerSlot::prefix(peer);
        self.by_peer.partition_point(|entry| {
            entry.prefix < prefix
                || (entry.prefix == prefix
                    && self.rows.get(entry.slot).is_some_and(|endpoint| {
                        (endpoint.sender.peer(), entry.slot.offset()) < (*peer, offset)
                    }))
        })
    }

    // The prefix only orders the index compactly; identity always comes from
    // the original sender, including when several peers share a prefix.
    fn peer_at(&self, rank: usize, peer: &PeerId) -> Option<(Slot, &Endpoint)> {
        let entry = self.by_peer.get(rank)?;
        if entry.prefix != PeerSlot::prefix(peer) {
            return None;
        }
        let endpoint = self.rows.get(entry.slot)?;
        (endpoint.sender.peer() == *peer).then_some((entry.slot, endpoint))
    }

    fn has_previous_peer(&self, rank: usize, peer: &PeerId) -> bool {
        rank.checked_sub(1)
            .and_then(|before| self.peer_at(before, peer))
            .is_some()
    }

    pub(super) fn has_peer(&self, peer: &PeerId) -> bool {
        self.peer_at(self.peer_start(peer, 0), peer).is_some()
    }

    pub(super) fn for_peer_from(
        &self,
        peer: PeerId,
        offset: usize,
    ) -> impl Iterator<Item = (Slot, &Endpoint)> {
        (self.peer_start(&peer, offset)..self.by_peer.len())
            .map_while(move |rank| self.peer_at(rank, &peer))
    }

    pub(super) fn contact(
        &self,
        peer: PeerId,
        target: SocketAddr,
        socket: Option<usize>,
    ) -> Option<(Slot, &Endpoint)> {
        self.contacts(peer, target)
            .find(|(_, endpoint)| socket.is_none_or(|id| endpoint.socket == id))
    }

    pub(super) fn contacts(
        &self,
        peer: PeerId,
        target: SocketAddr,
    ) -> impl Iterator<Item = (Slot, &Endpoint)> {
        self.for_peer_from(peer, 0)
            .filter(move |(_, endpoint)| endpoint.target() == target)
    }

    pub(super) fn uses_socket(&self, socket: usize) -> bool {
        self.rows.values().any(|endpoint| endpoint.socket == socket)
    }

    pub(super) fn send_slot(&self, id: u32, peer: PeerId, source: u64) -> Option<Slot> {
        let slot = self.queue_ids.slot(id)?;
        let endpoint = self.get(slot)?;
        let queues = endpoint.queues;
        (!endpoint.is_retiring()
            && queues.source == source
            && (queues.kx == id || queues.boxed == Some(id))
            && endpoint.sender.peer() == peer)
            .then_some(slot)
    }

    pub(super) fn prepare(
        &mut self,
        path: Path,
        context: EndpointContext,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<EndpointAdmission, EndpointPlanError> {
        let target = path.target.address();
        if let Some((_, endpoint)) = self.contact(path.peer, target, Some(path.socket)) {
            return Ok(EndpointAdmission::existing(endpoint));
        }
        let slot = self.rows.reserve_slot()?;
        self.deadlines.reserve(slot)?;
        self.withdrawals.reserve(slot)?;
        try_reserve_bounded(&mut self.by_peer, self.limit, 1)?;
        let ids = self.queue_ids.reserve(1)?;
        let kx = ids.first();
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        let network = classify(target).map_err(EndpointPlanError::Classification)?;
        let sender = Sender::new(
            context.local,
            path.peer,
            crate::socket::layout_for(IpFamily::from(target)),
            context.transmit,
            context.now,
        )?;
        let endpoint = Endpoint {
            target: path.target,
            socket: path.socket,
            generation,
            network,
            queues: Queues {
                source: context.source,
                kx,
                boxed: None,
            },
            sender,
            last_ack: context.now,
            phase: Phase::Live,
        };
        let queue = endpoint.queue(kx, u64::MAX, false)?;
        let address = AddressText::new(target)?;
        let frame = frozen(address.queue_setup_size(), |out| {
            queue.setup(address.bytes(), out)
        })?;
        Ok(EndpointAdmission::New(EndpointPlan {
            frame,
            insert: InsertEndpoint {
                endpoint,
                ids,
                slot,
            },
        }))
    }

    /// Publish a route and report the peer if it had no previous route.
    pub(super) fn insert(
        &mut self,
        prepared: InsertEndpoint,
        now: u64,
    ) -> Result<Option<PeerId>, Error> {
        let peer = prepared.endpoint.sender.peer();
        let generation = prepared.endpoint.generation;
        let slot = self
            .rows
            .insert_reserved(prepared.endpoint)
            .map_err(|r| r.reason)?;
        debug_assert_eq!(slot, prepared.slot);
        self.generation = generation;
        let rank = self.peer_start(&peer, slot.offset());
        let first_for_peer =
            self.peer_at(rank, &peer).is_none() && !self.has_previous_peer(rank, &peer);
        debug_assert!(self.by_peer.len() < self.by_peer.capacity());
        self.by_peer.insert(
            rank,
            PeerSlot {
                prefix: PeerSlot::prefix(&peer),
                slot,
            },
        );
        self.queue_ids.install(slot, prepared.ids);
        self.deadlines.arm(&self.rows, slot, now);
        Ok(first_for_peer.then_some(peer))
    }

    /// Stage output only for increased credit on the attached source. Credit
    /// on a detached source is reflected by queue restoration's next SETUP.
    pub(super) fn acknowledge(
        &mut self,
        slot: Slot,
        peer: PeerId,
        ack: Ack,
        now: u64,
        source: u64,
        room: Budget,
    ) -> Result<Option<QueueGrant>, Error> {
        let endpoint = self.rows.get_mut(slot).ok_or(Error::Stale)?;
        let queues = endpoint.queues;
        let target = endpoint.target();
        let boxed_mtu = endpoint.sender.boxed_mtu();
        let prepared = endpoint.sender.prepare_acknowledgement(peer, ack, now)?;
        let effect = if let Some(delta) = prepared.delta().filter(|_| queues.source == source) {
            let address = queues
                .boxed
                .is_none()
                .then(|| AddressText::new(target))
                .transpose()?;
            let size = address
                .as_ref()
                .map_or(transport::QUEUE_UPDATE_BYTES, AddressText::queue_setup_size);
            if room.frames == 0 || room.bytes < size {
                return Err(Error::WouldBlock);
            }
            let (id, new_queue) = if let Some(id) = queues.boxed {
                (id, None)
            } else {
                let ids = self.queue_ids.reserve(1)?;
                let id = ids.first();
                let queues = Queues {
                    boxed: Some(id),
                    ..queues
                };
                (id, Some(QueuePlan { slot, queues, ids }))
            };
            let queue = Queue {
                id,
                peer,
                network: endpoint.network,
                mtu: u32::try_from(boxed_mtu).map_err(|_| Error::TooLarge)?,
                length: u64::from(delta.get()),
                priority: 1,
            };
            let frame = frozen(size, |out| {
                if let Some(address) = &address {
                    queue.setup(address.bytes(), out)
                } else {
                    queue.update(out)
                }
            })?;
            Some(QueueGrant { frame, new_queue })
        } else {
            None
        };
        if prepared.commit() != Grant::Unknown && endpoint.last_ack != now {
            endpoint.last_ack = now;
            self.deadlines.arm(&self.rows, slot, now);
        }
        Ok(effect)
    }

    pub(super) fn reserve_restore(
        &mut self,
        slot: Slot,
        source: u64,
        needs_box: bool,
    ) -> Result<QueuePlan, Error> {
        let ids = self.queue_ids.reserve(1 + u32::from(needs_box))?;
        let first = ids.first();
        let queues = Queues {
            source,
            kx: first,
            boxed: needs_box.then_some(first + 1),
        };
        Ok(QueuePlan { slot, queues, ids })
    }

    pub(super) fn install_queues(&mut self, plan: QueuePlan) -> Result<(), Error> {
        let endpoint = self
            .get_mut(plan.slot)
            .filter(|endpoint| !endpoint.is_retiring())
            .ok_or(Error::Stale)?;
        endpoint.queues = plan.queues;
        self.queue_ids.install(plan.slot, plan.ids);
        Ok(())
    }

    pub(super) fn detach_queues(&mut self) -> Result<(), Error> {
        self.queue_ids.detach();
        // A withdrawal that belonged to the lost MQ now retires without a DOWN.
        while let Some(slot) = self.withdrawals.first_from(0, None) {
            let endpoint = self.rows.get_mut(slot).ok_or(Error::Stale)?;
            let Phase::WaitingForDowns(downs) = endpoint.phase else {
                return Err(Error::Stale);
            };
            self.withdrawals.remove(slot, downs);
            endpoint.phase = Phase::Retiring;
            self.deadlines.mark_due(&self.rows, slot);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, slot: Slot) -> Option<RemovedEndpoint> {
        let endpoint = self.rows.get(slot)?;
        let peer = endpoint.sender.peer();
        let phase = endpoint.phase;
        let rank = self.peer_start(&peer, slot.offset());
        debug_assert_eq!(self.by_peer[rank].slot, slot);
        let last_for_peer =
            self.peer_at(rank + 1, &peer).is_none() && !self.has_previous_peer(rank, &peer);
        self.by_peer.remove(rank);
        self.deadlines.disarm(&self.rows, slot);
        if let Phase::WaitingForDowns(downs) = phase {
            self.withdrawals.remove(slot, downs);
        }
        let endpoint = self.rows.remove(slot)?;
        self.deadlines.reclaim(self.rows.extent());
        self.withdrawals.reclaim(self.rows.extent());
        for id in [Some(endpoint.queues.kx), endpoint.queues.boxed]
            .into_iter()
            .flatten()
        {
            self.queue_ids.remove(slot, id);
        }
        if self.rows.is_empty() {
            self.by_peer = Vec::new();
            self.queue_ids.release_storage();
        } else {
            reclaim_sparse(&mut self.by_peer);
            self.rows.reclaim_sparse_capacity();
            self.queue_ids.reclaim();
        }
        Some(RemovedEndpoint {
            endpoint,
            last_for_peer,
        })
    }

    pub(super) fn clear(&mut self) {
        for endpoint in self.rows.values_mut() {
            endpoint.sender.close();
        }
        self.rows.clear();
        self.deadlines.clear();
        self.withdrawals.clear();
        self.by_peer = Vec::new();
        self.queue_ids.release_storage();
    }
}
