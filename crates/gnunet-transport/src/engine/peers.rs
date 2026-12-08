//! Stable peer rows and their ordered identity index.
use super::{
    ClientId, CoreResponse, Engine, FragmentAcks, InboundAllocation, Output, PeerId, Role,
    dv_bridge::InstalledPath, p2p, slots,
};
use alloc::{collections::VecDeque, vec::Vec};
use core::{
    ops::{Index, IndexMut},
    slice::{Iter, IterMut},
};
use gnunet_types::Error;

pub(super) struct Peer {
    id: PeerId,
    pub(super) installed_path: Option<InstalledPath>,
    connected: bool,
    // One stale transition per inbound-activity period, independent of
    // direct or virtual connectivity and route validation expiration.
    pub(super) liveness_expired: bool,
    pub(super) remote_sequence: Option<u32>,
    pub(super) remote_time: u64,
    pub(super) remote_burst_rtt: u64,
    pub(super) outbound_window: u64,
    pub(super) outbound_used: u64,
    pub(super) inbound_used: u64,
    pub(super) inbound_released: u64,
    pub(super) loss_anchor_sent: u64,
    pub(super) loss_anchor_released: u64,
    pub(super) ack_counter: u32,
    pub(super) fragment_acks: FragmentAcks,
    pub(super) flow_sequence: u32,
    pub(super) flow_time: u64,
    pub(super) monitor_last_flow: u64,
    pub(super) monitor_incoming_window: u64,
    pub(super) flow_next: u64,
    pub(super) flow_waiting_range: bool,
    pub(super) flow_dirty: bool,
    pub(super) last_inbound: u64,
    pub(super) rtt: u64,
    pub(super) core_window: i64,
    pub(super) received: VecDeque<InboundAllocation>,
    pub(super) receive_release_pending: bool,
}

impl Peer {
    fn new(id: PeerId, now: u64) -> Self {
        Self {
            id,
            installed_path: None,
            connected: false,
            liveness_expired: false,
            remote_sequence: None,
            remote_time: 0,
            remote_burst_rtt: u64::MAX,
            outbound_window: p2p::DEFAULT_WINDOW,
            outbound_used: 0,
            inbound_used: 0,
            inbound_released: 0,
            loss_anchor_sent: 0,
            loss_anchor_released: 0,
            ack_counter: 0,
            fragment_acks: FragmentAcks::default(),
            flow_sequence: 0,
            flow_time: 0,
            monitor_last_flow: 0,
            monitor_incoming_window: 0,
            flow_next: now,
            flow_waiting_range: false,
            flow_dirty: true,
            last_inbound: now,
            rtt: 0,
            core_window: 4,
            received: VecDeque::new(),
            receive_release_pending: false,
        }
    }

    pub(super) const fn id(&self) -> PeerId {
        self.id
    }

    pub(super) const fn is_connected(&self) -> bool {
        self.connected
    }
}

impl Engine {
    fn peer_connect_clients(&self, slot: Option<usize>) -> impl Iterator<Item = &ClientId> + Clone {
        let needed = slot.is_none_or(|slot| !self.peers[slot].is_connected());
        self.clients
            .iter()
            .filter(move |client| needed && client.role == Role::Core)
            .map(|client| &client.id)
    }

    fn peer_connect_room(&self, clients: usize, additional: usize) -> bool {
        clients
            .checked_add(additional)
            .is_some_and(|needed| self.output.room(needed))
    }

    pub(super) fn peer_connect_fits(&self, slot: Option<usize>, additional: usize) -> bool {
        self.peer_connect_room(self.peer_connect_clients(slot).count(), additional)
    }

    pub(super) fn prepare_peer_connect(
        &self,
        slot: Option<usize>,
        peer: PeerId,
        additional: usize,
    ) -> Result<Vec<Output>, Error> {
        let clients = self.peer_connect_clients(slot);
        let count = clients.clone().count();
        if !self.peer_connect_room(count, additional) {
            return Err(Error::WouldBlock);
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        for client in clients {
            output.push(Self::core_output(
                client.clone(),
                CoreResponse::Connected(peer),
            )?);
        }
        Ok(output)
    }

    // Direct validation, virtual path installation, and final path loss all
    // publish the same reachability transition to the discovery scheduler.
    pub(super) fn set_peer_connected(&mut self, slot: usize, connected: bool) -> bool {
        let peer = &mut self.peers[slot];
        if peer.connected == connected {
            return false;
        }
        peer.connected = connected;
        self.demands
            .peer_connection_changed(peer.id(), self.last_monotonic, connected);
        true
    }
}

pub(super) enum Admission {
    Existing(usize),
    New {
        slot: usize,
        peer: PeerId,
        rank: usize,
    },
}

impl Admission {
    pub(super) const fn existing(&self) -> Option<usize> {
        match *self {
            Self::Existing(slot) => Some(slot),
            Self::New { .. } => None,
        }
    }

    pub(super) const fn slot(&self) -> usize {
        match *self {
            Self::Existing(slot) | Self::New { slot, .. } => slot,
        }
    }
}

#[derive(Default)]
pub(super) struct Peers {
    // Rows keep their admission order and slot for the life of the Engine.
    rows: Vec<Peer>,
    by_id: Vec<usize>,
}

impl Peers {
    fn search(&self, id: PeerId) -> Result<usize, usize> {
        self.by_id
            .binary_search_by(|&slot| self.rows[slot].id.cmp(&id))
    }

    pub(super) fn position(&self, id: PeerId) -> Option<usize> {
        self.search(id).ok().map(|rank| self.by_id[rank])
    }

    pub(super) fn find(&self, id: PeerId) -> Option<&Peer> {
        self.position(id).map(|slot| &self.rows[slot])
    }

    pub(super) fn find_mut(&mut self, id: PeerId) -> Option<&mut Peer> {
        self.position(id).map(|slot| &mut self.rows[slot])
    }

    pub(super) fn get(&self, slot: usize) -> Option<&Peer> {
        self.rows.get(slot)
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn iter(&self) -> Iter<'_, Peer> {
        self.rows.iter()
    }

    pub(super) fn iter_mut(&mut self) -> IterMut<'_, Peer> {
        self.rows.iter_mut()
    }

    pub(super) fn reserve(&mut self, id: PeerId, limit: usize) -> Result<Admission, Error> {
        let rank = match self.search(id) {
            Ok(rank) => return Ok(Admission::Existing(self.by_id[rank])),
            Err(rank) => rank,
        };
        slots::reserve_vec(&mut self.rows, limit)?;
        slots::reserve_vec(&mut self.by_id, limit)?;
        Ok(Admission::New {
            slot: self.rows.len(),
            peer: id,
            rank,
        })
    }

    /// Commit the only pending admission after the caller's other preflights.
    pub(super) fn commit(&mut self, admission: Admission, now: u64) -> usize {
        match admission {
            Admission::Existing(slot) => slot,
            Admission::New { slot, peer, rank } => {
                debug_assert_eq!(slot, self.rows.len());
                debug_assert_eq!(self.search(peer), Err(rank));
                self.rows.push(Peer::new(peer, now));
                self.by_id.insert(rank, slot);
                slot
            }
        }
    }
}

impl Index<usize> for Peers {
    type Output = Peer;

    fn index(&self, slot: usize) -> &Peer {
        &self.rows[slot]
    }
}

impl IndexMut<usize> for Peers {
    fn index_mut(&mut self, slot: usize) -> &mut Peer {
        &mut self.rows[slot]
    }
}
