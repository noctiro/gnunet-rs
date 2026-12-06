//! Packed connections and their live TRANSPORT queue and callback identities.
use super::{AdmissionCredit, DriverId, Instant, PackedSlot, Protocol, Role, Sending};
use crate::{
    application::{FrameId, LinkSlot},
    endpoint::ConnectionRoute,
};
use gnunet_resources::PackedSlots;
use gnunet_service_runtime::readiness::ReadySlots;
use std::{num::NonZeroU32, task::Waker};

mod index;
mod poll;
mod publication;
mod routes;
mod schedule;
#[cfg(all(test, feature = "fresh-tls"))]
mod tests;
use index::{FlowId, Index};
use publication::{Publications, Wait};
use routes::Routes;
use schedule::{Mutation, Schedule};

pub(super) struct Incoming<'id> {
    id: FlowId,
    pub(super) frame: FrameId<'id>,
    pub(super) written: bool,
    pub(super) hard: Instant,
}

impl Incoming<'_> {
    pub(super) fn id(&self) -> [u8; 8] {
        self.id.0
    }
}

pub(super) enum ConnectionPhase {
    Handshaking {
        connecting: quinn::Connecting,
        local: [u8; 32],
    },
    Established(LinkSlot),
    Closing {
        link: Option<LinkSlot>,
        deadline: Option<Instant>,
    },
}

enum Peer {
    Unclaimed,
    Claimed([u8; 32]),
    Expected([u8; 32]),
}

impl From<Role> for Peer {
    fn from(role: Role) -> Self {
        match role {
            Role::Acceptor => Self::Unclaimed,
            Role::Initiator { expected } => Self::Expected(expected),
        }
    }
}

impl Peer {
    fn role(&self) -> Role {
        match *self {
            Self::Unclaimed | Self::Claimed(_) => Role::Acceptor,
            Self::Expected(expected) => Role::Initiator { expected },
        }
    }
}

pub(super) struct Row<'id> {
    id: u32,
    pub(super) mtu: u32,
    pub(super) network: u32,
    pub(super) driver: DriverId,
    connection: ConnectionPhase,
    route: ConnectionRoute,
    peer: Peer,
    pub(super) advertised: bool,
    pub(super) queue_written: bool,
    pub(super) admission: AdmissionCredit,
    pub(super) down: bool,
    pub(super) down_written: bool,
    pub(super) hard: Instant,
    pub(super) idle: Instant,
    pub(super) input: Option<Instant>,
    pub(super) send: Option<Sending>,
    incoming: Option<Incoming<'id>>,
    wake: Waker,
    publication: Option<Wait>,
}
impl<'id> Row<'id> {
    pub(super) fn id(&self) -> u32 {
        self.id
    }

    pub(super) fn incoming(&self) -> Option<&Incoming<'id>> {
        self.incoming.as_ref()
    }

    pub(super) fn peer(&self) -> Option<[u8; 32]> {
        match self.peer {
            Peer::Unclaimed => None,
            Peer::Claimed(peer) | Peer::Expected(peer) => Some(peer),
        }
    }

    pub(super) fn inbound(&self) -> bool {
        !matches!(self.peer, Peer::Expected(_))
    }

    fn record_claim(&mut self, claim: [u8; 32]) -> Result<(), Protocol> {
        match self.peer {
            Peer::Unclaimed => self.peer = Peer::Claimed(claim),
            Peer::Claimed(peer) | Peer::Expected(peer) if peer == claim => {}
            _ => return Err(Protocol::Conflict),
        }
        Ok(())
    }

    pub(super) fn link(&self) -> Option<LinkSlot> {
        match self.connection {
            ConnectionPhase::Handshaking { .. } => None,
            ConnectionPhase::Established(link) => Some(link),
            ConnectionPhase::Closing { link, .. } => link,
        }
    }

    pub(super) fn is_closing(&self) -> bool {
        matches!(self.connection, ConnectionPhase::Closing { .. })
    }

    pub(super) fn retire_deadline(&self) -> Option<Instant> {
        match self.connection {
            ConnectionPhase::Closing { deadline, .. } => deadline,
            _ => None,
        }
    }

    pub(super) fn begin_close(&mut self, deadline: Option<Instant>) {
        // A pending handshake drops here; an established link remains bound
        // to this row until its driver and callback debts are retired.
        self.connection = ConnectionPhase::Closing {
            link: self.link(),
            deadline: match (self.retire_deadline(), deadline) {
                (Some(old), Some(new)) => Some(old.min(new)),
                (old, new) => old.or(new),
            },
        };
    }

    pub(super) fn request_application(&self) {
        if !self.is_closing() {
            self.wake.wake_by_ref();
        }
    }
}

pub(super) struct Rows<'id> {
    packed: PackedSlots<Row<'id>>,
    queues: Index<u32>,
    flows: Index<FlowId>,
    routes: Routes,
    next_queue: u32,
    next_flow: u64,
    ready: ReadySlots,
    publications: Publications,
    schedule: Schedule,
}

impl<'id> Rows<'id> {
    pub(super) fn new(limit: usize, hard: Instant) -> Result<Self, Protocol> {
        Ok(Self {
            packed: PackedSlots::new(limit)?,
            queues: Index::new(),
            flows: Index::new(),
            routes: Routes::new(),
            next_queue: 0,
            next_flow: 0,
            ready: ReadySlots::new(limit)?,
            publications: Publications::default(),
            schedule: Schedule::new(hard),
        })
    }

    pub(super) fn reserve_create(&mut self, route: ConnectionRoute) -> Result<(), Protocol> {
        // A CREATE repeats an original route only on the same local listener.
        if self.routes.contains(route) {
            return Err(Protocol::Conflict);
        }
        self.reserve_row(true)
    }

    pub(super) fn reserve_accept(&mut self, route: ConnectionRoute) -> Result<(), Protocol> {
        // Independently accepted CIDs can share one route.
        self.reserve_row(!self.routes.contains(route))
    }

    fn reserve_row(&mut self, new_route: bool) -> Result<(), Protocol> {
        self.next_queue_id()?;
        let slot = self.packed.reserve_slot()?;
        self.queues.reserve()?;
        if new_route {
            self.routes.reserve()?;
        }
        self.schedule.reserve(slot, self.packed.limit())?;
        self.ready.reserve(slot.offset())
    }

    fn next_queue_id(&self) -> Result<NonZeroU32, Protocol> {
        self.next_queue
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(Protocol::Overflow)
    }

    fn insert_reserved(
        &mut self,
        route: ConnectionRoute,
        build: impl FnOnce(u32, Waker, ConnectionRoute) -> Row<'id>,
    ) -> Result<(), Protocol> {
        // The native wake ticket stays fixed through a local MQ rekey.
        let id = self.next_queue_id()?;
        let binding = self.queues.reserved_vacancy(id.get())?;
        let claim = self.routes.prepare(route)?;
        let entry = self.packed.reserved_entry()?;
        let slot = entry.slot();
        let row = build(id.get(), self.ready.install(slot.offset())?, route);
        self.schedule.observe(slot, &row);
        binding.insert(entry.insert(row));
        claim.commit();
        self.next_queue = id.get();
        Ok(())
    }

    pub(super) fn resume_publication(&self) {
        self.ready.schedule_all();
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Row<'id>> {
        self.packed.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<Mutation<'_, 'id>> {
        self.schedule.edit(&mut self.packed, slot)
    }

    pub(super) fn at(&self, position: usize) -> Option<(PackedSlot, &Row<'id>)> {
        self.packed.at(position)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Row<'id>> {
        self.packed.values()
    }

    pub(super) fn len(&self) -> usize {
        self.packed.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.packed.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.packed.is_full()
    }

    pub(super) fn queue_mut(&mut self, id: u32) -> Option<Mutation<'_, 'id>> {
        let slot = self.queues.slot(id)?;
        self.get_mut(slot).filter(|change| change.row.id == id)
    }

    pub(super) fn deadline(&self) -> Instant {
        self.schedule.bound()
    }

    pub(super) fn refresh_deadline(&mut self) {
        self.schedule.refresh_bound(&self.packed);
    }

    pub(super) fn maintenance_from(&self, offset: usize) -> Option<PackedSlot> {
        self.schedule.work_from(offset)
    }

    pub(super) fn mark_incoming_written(&mut self, id: [u8; 8]) -> Result<(), Protocol> {
        let id = FlowId(id);
        let slot = self.flows.slot(id).ok_or(Protocol::Stale)?;
        let incoming = self
            .packed
            .get_mut(slot)
            .and_then(|row| row.incoming.as_mut())
            .filter(|incoming| incoming.id == id)
            .ok_or(Protocol::Stale)?;
        incoming.written = true;
        Ok(())
    }

    pub(super) fn edit(&mut self, position: usize) -> Option<Edit<'_, 'id>> {
        let (slot, row) = self.packed.at_mut(position)?;
        Some(Edit {
            row,
            slot,
            schedule: &mut self.schedule,
            queues: &mut self.queues,
            flows: &mut self.flows,
            next_queue: &mut self.next_queue,
        })
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Row<'id>> {
        self.cancel_publication(slot).ok()?;
        let row = self.packed.remove_retaining_initial_capacity(slot)?;
        self.ready.remove(slot.offset());
        self.schedule.remove(slot, self.packed.is_empty());
        self.queues.remove(row.id, slot);
        if let Some(incoming) = row.incoming() {
            self.flows.remove(incoming.id, slot);
        }
        self.routes.retire(row.route);
        Some(row)
    }

    pub(super) fn reclaim(&mut self) {
        self.packed.reclaim_sparse_capacity();
        self.queues.reclaim();
        self.flows.reclaim();
        self.routes.reclaim();
        self.schedule.reclaim(self.packed.extent());
    }

    pub(super) fn clear(&mut self) {
        self.stop_application();
        self.packed.clear();
        self.queues.clear();
        self.flows.clear();
        self.routes.clear();
        self.schedule.clear();
    }

    pub(super) fn stop_application(&mut self) {
        self.discard_publications();
        self.ready.clear();
    }
}

pub(super) struct Edit<'table, 'id> {
    pub(super) row: &'table mut Row<'id>,
    slot: PackedSlot,
    schedule: &'table mut Schedule,
    queues: &'table mut Index<u32>,
    flows: &'table mut Index<FlowId>,
    next_queue: &'table mut u32,
}

impl Drop for Edit<'_, '_> {
    fn drop(&mut self) {
        self.schedule.observe(self.slot, self.row);
    }
}

fn reclaim_buffer<T>(items: &mut Vec<T>, needed: usize) {
    const RETAIN: usize = 4;
    if items.capacity() <= RETAIN || needed > items.capacity() / 4 {
        return;
    }
    let mut smaller = Vec::new();
    if smaller.try_reserve_exact((needed * 2).max(RETAIN)).is_ok() {
        smaller.append(items);
        *items = smaller;
    }
}

impl<'id> Edit<'_, 'id> {
    pub(super) fn take_incoming(&mut self) -> Option<Incoming<'id>> {
        let incoming = self.row.incoming.take()?;
        self.flows.remove(incoming.id, self.slot);
        Some(incoming)
    }

    pub(super) fn renew_queue(&mut self) -> Result<(), Protocol> {
        let id = self.next_queue.checked_add(1).ok_or(Protocol::Overflow)?;
        self.queues.rekey(self.row.id, id, self.slot)?;
        self.row.id = id;
        *self.next_queue = id;
        Ok(())
    }
}
