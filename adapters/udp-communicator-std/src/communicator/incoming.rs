//! Datagram authentication, endpoint preflight and receive admission.
use super::*;
use crate::discovery::validation::Scoped;
use crate::ipc::{RECEIVE_EFFECT_FRAMES, incoming_frame_bound};
use gnunet_service_runtime::network::link_local_zone;
use gnunet_udp_communicator_core::{
    handshake,
    receive::{Policy as RxPolicy, ReceiveEffects},
    wire,
};

impl Communicator<'_> {
    pub(super) fn poll_incoming(
        &mut self,
        cx: &mut Context<'_>,
        identity: &Identity,
        journal: &mut Journal,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Option<Activity>, Failure> {
        let mut round = self.sockets.receive_round(cx);
        while let Some((socket, result)) = self.sockets.receive_next(cx, &mut round) {
            let activity = match result {
                Ok(receipt) => {
                    let activity =
                        self.incoming(socket, identity, journal, receipt, now, classify)?;
                    if activity.is_none() {
                        self.sockets
                            .get_mut(socket)
                            .ok_or(Error::Stale)?
                            .park_received(receipt)?;
                    }
                    activity
                }
                Err(SocketError::Io(error))
                    if gnunet_native::network::isolated_datagram_receive_error(&error) =>
                {
                    Some(Activity::ReceiveError { socket, error })
                }
                Err(error) => return Err(error.into()),
            };
            if activity.is_some() {
                self.sockets.received(socket);
                return Ok(activity);
            }
        }
        Ok(None)
    }

    fn classification_refused(
        socket: &mut DatagramSocket,
        receipt: Receipt,
        peer: PeerId,
        operation: AddressUse,
        error: io::Error,
    ) -> Result<Option<Activity>, Failure> {
        socket.consume(receipt)?;
        Ok(Some(Activity::ClassificationFailed {
            peer,
            target: receipt.address(),
            operation,
            error,
        }))
    }
    fn discarded(
        socket: &mut DatagramSocket,
        receipt: Receipt,
        error: Error,
    ) -> Result<Option<Activity>, Failure> {
        socket.consume(receipt)?;
        Ok(Some(Activity::Discarded(error)))
    }
    pub(super) fn incoming(
        &mut self,
        socket: usize,
        identity: &Identity,
        journal: &mut Journal,
        receipt: Receipt,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Option<Activity>, Failure> {
        match self.burst_probe(socket, receipt) {
            Ok(burst::Probe::Selected) => return Ok(Some(Activity::Burst)),
            Ok(burst::Probe::Pending) => return Ok(None),
            Ok(burst::Probe::Unrelated) => {}
            Err(error) => {
                self.close();
                return Err(error);
            }
        }
        if receipt.len() == gnunet_nat_burst_host::wire::MESSAGE_BYTES
            && socket < self.sockets.defaults().len()
            && self.burst.is_some()
        {
            let order = self.burst.as_ref().ok_or(Error::Stale)?.policy.remote_order;
            let native = self.sockets.get_mut(socket).ok_or(Error::Stale)?;
            let probe =
                gnunet_nat_burst_host::wire::BurstMessage::decode(native.bytes(receipt)?, order)?;
            if probe.local_port != 0 || probe.peer == self.local {
                return Self::discarded(native, receipt, Error::InvalidInput);
            }
            // An unsigned BURST is not discovery or authenticated ingress and
            // must not establish a link-local route, even on an explicit bind.
            let target = match PortableEndpoint::new(receipt.address())
                .and_then(|endpoint| native.portable_target(endpoint))
            {
                Ok(target) => target,
                Err(error) => return Self::discarded(native, receipt, error),
            };
            if !self.room(1, 256) {
                return Ok(None);
            }
            let admission = self.prepare_endpoint_on(probe.peer, target, socket, now, classify);
            let native = self.sockets.get_mut(socket).ok_or(Error::Stale)?;
            match admission {
                Ok(EndpointAdmission::New(plan)) => self.commit_endpoint(plan)?,
                Ok(EndpointAdmission::Live) => {}
                Ok(EndpointAdmission::Retiring) => {
                    return Self::discarded(native, receipt, Error::NotReady);
                }
                Err(EndpointPlanError::Protocol(error)) => {
                    return Self::discarded(native, receipt, error);
                }
                Err(EndpointPlanError::Classification(error)) => {
                    return Self::classification_refused(
                        native,
                        receipt,
                        probe.peer,
                        AddressUse::Probe,
                        error,
                    );
                }
            }
            self.sockets
                .get_mut(socket)
                .ok_or(Error::Stale)?
                .consume(receipt)?;
            return Ok(Some(Activity::Burst));
        }
        if self.ack.is_some() {
            return Ok(None);
        }
        let Some(incoming_bound) = incoming_frame_bound(receipt.len()) else {
            return Self::discarded(
                self.sockets.get_mut(socket).ok_or(Error::Stale)?,
                receipt,
                Error::TooLarge,
            );
        };
        let bytes = incoming_bound.checked_add(512).ok_or(Error::Overflow)?;
        if bytes > self.capacity.bytes() {
            return Self::discarded(
                self.sockets.get_mut(socket).ok_or(Error::Stale)?,
                receipt,
                Error::Capacity,
            );
        }
        if !self.room(RECEIVE_EFFECT_FRAMES, bytes) {
            return Ok(None);
        }
        let result = self.incoming_staged(socket, identity, journal, receipt, now, classify);
        match result {
            Err(Failure::Core(
                error @ (Error::Authentication
                | Error::Replay
                | Error::Malformed
                | Error::Truncated
                | Error::InvalidInput
                | Error::Unsupported
                | Error::NotFound
                | Error::TooLarge
                | Error::Capacity),
            )) => Self::discarded(
                self.sockets.get_mut(socket).ok_or(Error::Stale)?,
                receipt,
                error,
            ),
            result => result,
        }
    }
    fn incoming_staged(
        &mut self,
        socket: usize,
        identity: &Identity,
        journal: &mut Journal,
        receipt: Receipt,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Option<Activity>, Failure> {
        let watermark = self.endpoints.generation();
        let context = self.endpoint_context(now);
        let default_socket = socket < self.sockets.defaults().len();
        let native = self.sockets.get_mut(socket).ok_or(Error::Stale)?;
        // The native route may need scope from this bind. The raw receipt
        // still supplies the observed address for discovery and events.
        let target = native.peer_target(receipt.address())?;
        let packet = native.bytes(receipt)?;
        let Some(kid) = packet
            .first_chunk::<32>()
            .filter(|_| packet.len() > wire::PREFIX)
        else {
            return Err(Error::Truncated.into());
        };
        let mut scratch = self.scratch.for_receipt(receipt)?;
        let path = |peer| Path {
            peer,
            target,
            socket,
        };
        let mut matched = false;
        let mut replay = false;
        let mut retiring_candidate = false;
        let mut received = None;
        let mut previous = None;
        while let Some(slot) = self.peers.candidate_after(kid, previous) {
            previous = Some(slot);
            let (peers, index) = self.peers.receive_parts()?;
            let peer = peers.get_mut(slot).ok_or(Error::Stale)?;
            let sender = peer.id;
            let admission = (|| {
                let prepared = peer
                    .receiver
                    .prepare_boxed(identity, packet, scratch.as_mut())?;
                let endpoint = match self.endpoints.prepare(path(sender), context, classify)? {
                    EndpointAdmission::New(plan) => Some(plan),
                    EndpointAdmission::Live => None,
                    EndpointAdmission::Retiring => return Ok(None),
                };
                let edits = prepared
                    .selector_changes()
                    .map(|changes| index.prepare(changes))
                    .transpose()?;
                let mut frames = self
                    .effect_buffers
                    .reserve_receive(sender, prepared.layout())?;
                let effects = prepared.commit_into(frames.message_output())?;
                if let Some(edits) = edits {
                    edits.apply(slot);
                }
                Ok::<_, EndpointPlanError>(Some((effects, endpoint, frames)))
            })();
            match admission {
                Ok(Some((effects, endpoint, frames))) => {
                    received = Some((slot, sender, true, effects, endpoint, frames));
                    break;
                }
                Ok(None) => retiring_candidate = true,
                Err(EndpointPlanError::Protocol(Error::NotFound)) => {}
                Err(EndpointPlanError::Protocol(Error::Replay)) => {
                    matched = true;
                    replay = true;
                }
                Err(EndpointPlanError::Protocol(Error::Authentication)) => matched = true,
                Err(EndpointPlanError::Protocol(error)) => return Err(error.into()),
                Err(EndpointPlanError::Classification(error)) => {
                    return Self::classification_refused(
                        native,
                        receipt,
                        sender,
                        AddressUse::Boxed,
                        error,
                    );
                }
            }
        }
        if received.is_none() && matched {
            return Self::discarded(
                native,
                receipt,
                if replay {
                    Error::Replay
                } else {
                    Error::Authentication
                },
            );
        }
        if received.is_none() && retiring_candidate {
            return Self::discarded(native, receipt, Error::NotReady);
        }
        if received.is_none() && receipt.len() == 96 && self.discovery.is_some() {
            let sender = match discovery::verify(packet, receipt.address(), self.local) {
                Ok(Some(sender)) => sender,
                Ok(None) => return Self::discarded(native, receipt, Error::NotFound),
                Err(error) => return Self::discarded(native, receipt, error),
            };
            let local = native.local_address();
            let state = self.discovery.as_mut().ok_or(Error::Stale)?;
            let scope = if link_local_zone(local).is_none()
                && link_local_zone(target.address()).is_some()
            {
                let Some(scope) = default_socket
                    .then(|| Scoped::observed(sender, target, socket, native, &state.rows))
                    .flatten()
                else {
                    return Self::discarded(native, receipt, Error::NotReady);
                };
                Some(scope)
            } else {
                None
            };
            let network = match classify(receipt.address()) {
                Ok(network) => network,
                Err(error) => {
                    return Self::classification_refused(
                        native,
                        receipt,
                        sender,
                        AddressUse::Discovery,
                        error,
                    );
                }
            };
            state.validations.stage(
                Discovered {
                    peer: sender,
                    source: receipt.address(),
                    network,
                },
                scope,
                now,
            )?;
            native.consume(receipt)?;
            return Ok(Some(Activity::Discovered));
        }
        let (peer_index, sender, boxed, effects, endpoint, frames) =
            if let Some(received) = received {
                received
            } else {
                let opened = match handshake::open(identity, packet, scratch.as_mut()) {
                    Ok(opened) => opened,
                    Err(error) => return Self::discarded(native, receipt, error),
                };
                let sender = opened.sender();
                let existing = self.peers.slot(sender);
                let (peers, index) = self.peers.receive_parts()?;
                if existing.is_none() {
                    peers.reserve_slot()?;
                }
                let endpoint = match self.endpoints.prepare(path(sender), context, classify) {
                    Ok(EndpointAdmission::New(plan)) => Some(plan),
                    Ok(EndpointAdmission::Live) => None,
                    Ok(EndpointAdmission::Retiring) => {
                        return Self::discarded(native, receipt, Error::NotReady);
                    }
                    Err(EndpointPlanError::Classification(error)) => {
                        return Self::classification_refused(
                            native,
                            receipt,
                            sender,
                            AddressUse::Initial,
                            error,
                        );
                    }
                    Err(EndpointPlanError::Protocol(error)) => return Err(error.into()),
                };
                let mut new_peer = if existing.is_none() {
                    let receiver = Receiver::new(
                        self.local,
                        sender,
                        RxPolicy {
                            secrets: self.transmit.secrets,
                            maximum_secret_bytes: self.transmit.maximum_secret_bytes,
                        },
                    )?;
                    Some(Peer::new(sender, receiver, now))
                } else {
                    None
                };
                let peer = match new_peer.as_mut() {
                    Some(peer) => peer,
                    None => peers
                        .get_mut(existing.ok_or(Error::Stale)?)
                        .ok_or(Error::Stale)?,
                };
                let prepared = peer.receiver.prepare_initial_opened(identity, opened)?;
                let edits = index.prepare(prepared.selector_changes())?;
                let mut frames = self
                    .effect_buffers
                    .reserve_receive(sender, prepared.layout())?;
                let effects = Self::received_or_history(
                    prepared.commit_into(journal, frames.message_output()),
                    journal,
                )?;
                let slot = if let Some(peer) = new_peer {
                    peers.insert_reserved(peer)?
                } else {
                    existing.ok_or(Error::Stale)?
                };
                edits.apply(slot);
                (slot, sender, false, effects, endpoint, frames)
            };
        drop(scratch);
        let staged = frames.finish(effects.acknowledgements).and_then(|frames| {
            if let Some(plan) = endpoint {
                self.commit_endpoint(plan)?;
            }
            Ok(frames)
        });
        let staged = match staged {
            Ok(frames) => frames,
            Err(error) => {
                // A committed receiver still needs retirement if its staged
                // first route could not be published.
                if !self.endpoints.has_peer(&sender) {
                    self.peers.routes_gone(sender, now);
                }
                return Err(error.into());
            }
        };
        if link_local_zone(target.address()).is_some()
            && let Some(state) = &mut self.discovery
        {
            // Only a committed INITIAL or BOXED receive can replace a
            // provisional discovery route with authenticated path evidence.
            state
                .validations
                .authenticated(sender, target.address(), socket, |lease| {
                    self.endpoints.retire_lease(lease);
                });
        }
        self.peers.touch(peer_index, now)?;
        if let Some(ack) = effects.incoming_ack {
            self.ack = Some(AckWork {
                peer: sender,
                ack,
                cursor: 0,
                watermark,
                release_input: false,
            });
        }
        for frame in staged {
            self.push(frame, Origin::Effect)?;
        }
        self.sockets
            .get_mut(socket)
            .ok_or(Error::Stale)?
            .consume(receipt)?;
        Ok(Some(Activity::Incoming {
            peer: sender,
            source: receipt.address(),
            boxed,
            bytes: receipt.len(),
        }))
    }
    fn received_or_history(
        result: Result<ReceiveEffects, Error>,
        journal: &mut Journal,
    ) -> Result<ReceiveEffects, Failure> {
        match result {
            Ok(value) => Ok(value),
            Err(Error::Storage | Error::OutcomeUnknown) => {
                if let Some(failure) = journal.take_failure() {
                    Err(Failure::History(JournalError::Native(failure)))
                } else {
                    Err(Error::OutcomeUnknown.into())
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}
