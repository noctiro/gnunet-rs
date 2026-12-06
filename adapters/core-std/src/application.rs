//! Official application request/notification ownership, without sockets or keys.
mod clients;
mod outbox;
mod reservations;
mod submissions;
mod subscriptions;

use crate::Limits;
use clients::Clients;
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameInput, FrameStorage, MessageSequence,
    core::{
        self, ClassOrder, Direction, KxState, OwnedSendMessages, PeerClass, PeerId,
        ReceivedRequest, Response, SendInput,
    },
};
use outbox::TrafficBody;
use reservations::{Budget, Claim};
use std::{collections::BTreeMap, task::Waker};
use submissions::{Admission, Plaintext, Submission, Submissions};

/// Result of one decoded request before link policy is applied.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Dispatch {
    Handled,
    Unknown,
}

/// Application admission and output eligibility derived from one peer session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum SendAccess {
    Unconfirmed,
    Blocked,
    Ready,
}

impl SendAccess {
    fn established(self) -> bool {
        self != Self::Unconfirmed
    }
}

/// Actual authenticated peer state, also used for a monitor's initial snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct PeerState {
    pub(crate) class: PeerClass,
    pub(crate) state: KxState,
    pub(crate) timeout: u64,
    pub(crate) access: SendAccess,
}

impl PeerState {
    fn monitor_response(self, peer: PeerId) -> Response<'static> {
        Response::Monitor {
            peer,
            state: self.state,
            timeout: self.timeout,
        }
    }
}

pub(crate) struct Applications {
    local: PeerId,
    class: PeerClass,
    order: ClassOrder,
    limits: Limits,
    clients: Clients,
    peers: BTreeMap<PeerId, PeerState>,
    submissions: Submissions,
    waiting_sends: BTreeMap<u64, PeerId>,
    budget: Budget,
}
impl Applications {
    pub(crate) fn new(local: PeerId, class: PeerClass, order: ClassOrder, limits: Limits) -> Self {
        Self {
            local,
            class,
            order,
            limits,
            clients: Clients::default(),
            peers: BTreeMap::new(),
            submissions: Submissions::new(limits.max_pending_frames),
            waiting_sends: BTreeMap::new(),
            budget: Budget::new(limits.max_reserved_bytes),
        }
    }
    pub(crate) fn attach(&mut self, id: u64, link: Waker) -> Result<(), Error> {
        self.clients.attach(id, link)
    }
    pub(crate) fn alive(&self, id: u64) -> bool {
        self.clients.get(id).is_some()
    }
    pub(crate) fn remove(&mut self, id: u64) {
        if let Some(mut client) = self.clients.remove(id, self.limits) {
            self.waiting_sends.remove(&id);
            client.retire(&mut self.budget);
        }
    }
    pub(crate) fn output(&self, id: u64) -> Option<&[u8]> {
        self.clients.get(id)?.outbox.front()
    }
    pub(crate) fn take_output(&mut self, id: u64) -> Option<FrameStorage> {
        let mut edit = self.clients.edit(id, self.limits)?;
        let client = edit.client();
        let waiting_for_room = client.requests.minimum_waiting_size().is_some()
            && !client.outbox.fits(core::PEER_LEN, self.limits);
        let frame = client.outbox.pop()?;
        if waiting_for_room && client.outbox.fits(core::PEER_LEN, self.limits) {
            self.budget.retry();
        }
        Some(frame)
    }
    pub(crate) fn request(&mut self, id: u64, input: FrameInput<'_>) -> Result<Dispatch, Error> {
        if self.waiting_sends.contains_key(&id) {
            if self.submissions.is_full() {
                return Err(Error::WouldBlock);
            }
            self.waiting_sends.remove(&id);
        }
        let Some(request) = ReceivedRequest::decode_known(input)? else {
            return Ok(Dispatch::Unknown);
        };
        match request {
            ReceivedRequest::Init { options, types } => {
                let client = self.clients.initialize(id, options, types)?;
                client.outbox.emit(
                    Response::InitReply {
                        identity: self.local,
                        class: self.class,
                    },
                    self.order,
                    self.limits,
                )?;
                for (&peer, s) in self.peers.iter().filter(|(_, p)| p.access.established()) {
                    client.outbox.emit(
                        Response::Connected {
                            peer,
                            class: s.class,
                        },
                        self.order,
                        self.limits,
                    )?;
                }
            }
            ReceivedRequest::Monitor => {
                let client = self.clients.monitor(id)?;
                for (&peer, s) in &self.peers {
                    client
                        .outbox
                        .emit(s.monitor_response(peer), self.order, self.limits)?;
                }
                client.outbox.emit(
                    Response::Monitor {
                        peer: PeerId([0; 32]),
                        state: KxState::SNAPSHOT_FINISHED,
                        timeout: u64::MAX,
                    },
                    self.order,
                    self.limits,
                )?;
            }
            ReceivedRequest::SendRequest {
                peer,
                size,
                request_id,
                ..
            } => {
                let mut edit = self.clients.edit(id, self.limits).ok_or(Error::Stale)?;
                let client = edit.client();
                if !client.is_application() {
                    return Err(Error::Malformed);
                }
                if peer != self.local
                    && !self
                        .peers
                        .get(&peer)
                        .is_some_and(|p| p.access.established())
                {
                    return Ok(Dispatch::Handled);
                }
                if peer != self.local && usize::from(size) > core::REMOTE_REQUEST_LIMIT {
                    return Err(Error::TooLarge);
                }
                client.requests.register(
                    Claim {
                        peer,
                        size,
                        request_id,
                    },
                    self.limits.max_peers,
                    &mut self.budget,
                )?;
                if client.outbox.fits(core::PEER_LEN, self.limits) {
                    self.budget.retry_if_affordable(size);
                }
                drop(edit);
                self.solicit();
            }
            ReceivedRequest::Send {
                peer,
                priority,
                messages,
                ..
            } => {
                let mut edit = self.clients.edit(id, self.limits).ok_or(Error::Stale)?;
                let client = edit.client();
                if !client.is_application() {
                    return Err(Error::Malformed);
                }
                let Some(reservation) = client.requests.for_send(&peer)? else {
                    return Ok(Dispatch::Handled);
                }; // legal old partial SEND after disconnect
                let body = messages.messages();
                let message_bytes = body.bytes().len();
                if message_bytes > reservation.size() {
                    return Err(Error::Malformed);
                }
                if peer == self.local {
                    reservation.consume(&mut self.budget, 0);
                    drop(edit);
                    self.loopback(messages);
                } else {
                    let Admission::Queued { retained_bytes } = self.submissions.push(
                        peer,
                        priority,
                        messages,
                        reservation.backing_limit(&self.budget),
                        || {
                            self.peers
                                .get(&peer)
                                .is_some_and(|p| p.access == SendAccess::Ready)
                        },
                    )?
                    else {
                        self.waiting_sends.insert(id, peer);
                        return Err(Error::WouldBlock);
                    };
                    reservation.consume(&mut self.budget, retained_bytes);
                    drop(edit);
                }
                self.solicit();
            }
        }
        Ok(Dispatch::Handled)
    }
    pub(crate) fn solicit(&mut self) {
        self.clients
            .solicit(&mut self.budget, self.order, self.limits);
    }
    pub(crate) fn find_submission(&self, fits: impl FnMut(usize) -> bool) -> Option<Submission> {
        self.submissions.find(fits)
    }
    pub(crate) fn submission(&self, submission: Submission) -> Option<Plaintext<'_>> {
        self.submissions.get(submission)
    }
    pub(crate) fn take_submission(&mut self, submission: Submission) -> Option<OwnedSendMessages> {
        let was_full = self.submissions.is_full();
        let frame = self.submissions.take(submission)?;
        self.budget.release(frame.retained_bytes());
        if was_full {
            self.retry_sends(true, None);
        }
        Some(frame)
    }

    #[cfg(test)]
    pub(crate) fn has_pending(&self, peer: PeerId) -> bool {
        self.submissions.has_pending(peer)
    }

    fn retry_sends(&mut self, capacity_available: bool, disconnected: Option<PeerId>) {
        self.waiting_sends.retain(|id, peer| {
            let canceled = disconnected.as_ref() == Some(peer);
            if (capacity_available || canceled)
                && let Some(client) = self.clients.get(*id)
            {
                client.outbox.schedule_link();
            }
            // A disconnected peer invalidates the cached capacity wait. Its
            // retained SEND must be consumed even if the queue is still full.
            !canceled
        });
    }

    pub(crate) fn set_peer(&mut self, peer: PeerId, state: PeerState) {
        let old = self.peers.insert(peer, state);
        let previous_access = old.map_or(SendAccess::Unconfirmed, |s| s.access);
        let established = state.access.established();
        let was_established = previous_access.established();
        let disconnected = was_established && !established;
        if established && previous_access != state.access {
            self.submissions
                .set_ready(peer, state.access == SendAccess::Ready);
        }
        let monitor = state.monitor_response(peer);
        let connection = match (was_established, established) {
            (false, true) => Some(Response::Connected {
                peer,
                class: state.class,
            }),
            (true, false) => Some(Response::Disconnected(peer)),
            _ => None,
        };
        if let Some(connection) = connection {
            self.clients.retain(self.limits, |id, c| {
                let response = if c.is_monitor() {
                    monitor
                } else if c.is_application() {
                    if disconnected {
                        c.requests.cancel(&peer, &mut self.budget);
                    }
                    connection
                } else {
                    return true;
                };
                if c.outbox.emit(response, self.order, self.limits).is_err() {
                    self.waiting_sends.remove(&id);
                    c.retire(&mut self.budget);
                    return false;
                }
                true
            });
        } else if old.is_none_or(|s| (s.state, s.timeout) != (state.state, state.timeout)) {
            self.clients
                .notify_monitors(monitor, self.order, self.limits);
        }
        if !established {
            let was_full = self.submissions.is_full();
            self.budget.release(self.submissions.discard(peer));
            let freed = was_full && !self.submissions.is_full();
            if disconnected || freed {
                self.retry_sends(freed, disconnected.then_some(peer));
            }
        }
    }
    pub(crate) fn remove_peer(&mut self, peer: PeerId) {
        if let Some(mut state) = self.peers.get(&peer).copied() {
            state.state = KxState::PEER_DISCONNECT;
            state.timeout = u64::MAX;
            state.access = SendAccess::Unconfirmed;
            self.set_peer(peer, state);
            self.peers.remove(&peer);
        }
    }
    pub(crate) fn traffic(
        &mut self,
        direction: Direction,
        peer: PeerId,
        messages: MessageSequence<'_>,
    ) {
        self.route_traffic(&[direction], peer, messages);
    }

    fn loopback(&mut self, messages: SendInput<'_>) {
        let [outbound, inbound] = [Direction::Outbound, Direction::Inbound]
            .map(|direction| self.clients.has_traffic_recipients(direction));
        if !outbound && !inbound {
            return;
        }
        let (header, input) = match messages.into_single_frame() {
            Ok(single) => single,
            Err(messages) => {
                self.route_traffic(
                    &[Direction::Outbound, Direction::Inbound],
                    self.local,
                    messages.messages().sequence(),
                );
                return;
            }
        };
        if outbound && inbound {
            // Outbound is observed first; only the final direction may detach.
            self.notify_traffic(
                Direction::Outbound,
                self.local,
                TrafficBody::Input {
                    header,
                    input: input.bytes().into(),
                },
            );
        }
        let direction = if inbound {
            Direction::Inbound
        } else {
            Direction::Outbound
        };
        self.notify_traffic(direction, self.local, TrafficBody::Input { header, input });
    }

    pub(crate) fn sent(&mut self, peer: PeerId, messages: OwnedSendMessages) {
        let direction = Direction::Outbound;
        if !self.clients.has_traffic_recipients(direction) {
            return;
        }
        match messages.into_single_frame() {
            Ok((header, mut frame)) => {
                self.notify_traffic(
                    direction,
                    peer,
                    TrafficBody::Input {
                        header,
                        input: frame.input(),
                    },
                );
            }
            Err(messages) => self.traffic(direction, peer, messages.messages().sequence()),
        }
    }

    fn route_traffic(
        &mut self,
        directions: &[Direction],
        peer: PeerId,
        messages: MessageSequence<'_>,
    ) {
        if !directions
            .iter()
            .any(|&direction| self.clients.has_traffic_recipients(direction))
        {
            return;
        }
        for frame in messages.frames() {
            for &direction in directions {
                self.notify_traffic(direction, peer, TrafficBody::Borrowed(frame));
            }
        }
    }

    fn notify_traffic(&mut self, direction: Direction, peer: PeerId, body: TrafficBody<'_>) {
        self.clients
            .traffic(direction, peer, body, self.limits, |id, client| {
                self.waiting_sends.remove(&id);
                client.retire(&mut self.budget);
            });
    }

    pub(crate) fn clear(&mut self) {
        self.clients.clear();
        self.peers.clear();
        self.submissions.clear();
        self.waiting_sends.clear();
        self.budget = Budget::new(self.limits.max_reserved_bytes);
    }
}
