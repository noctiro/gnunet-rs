//! Physical endpoint ownership beneath one logical DHT peer and job graph.
use super::*;
use gnunet_block::BlockType;
use gnunet_wire::official::dht::{PeerMessage, PeerPacket};

impl<'id> Server<'id> {
    pub(super) fn connect_native(&mut self, native: NativePeer<'id>) -> Result<(), Error> {
        if self.peers.iter().any(|peer| peer.native == native) {
            return Ok(());
        }
        let identity = native.identity().0;
        if self.routing_identity == Some(identity) {
            // A real PILS update may turn a formerly remote PID into self.
            // Keep native retirement/send debt separate from logical peers.
            return Ok(());
        }
        if self.peers.len() == self.peers.capacity() {
            return Err(Fault::Capacity.into());
        }
        let existing = self
            .peers
            .iter()
            .find(|peer| peer.native.identity().0 == identity)
            .map(|peer| peer.token);
        let token = match existing {
            Some(token) => token,
            None => {
                let owner = self.owner.as_mut().ok_or(Fault::NotReady)?;
                let token = owner.connect_peer(identity)?;
                self.neighbours
                    .connected(self.peers.is_empty(), owner.has_routing_slot(token)?);
                token
            }
        };
        self.peers.push(Peer {
            native,
            token,
            hello_pending: true,
            ip_preferred: false,
        });
        if matches!(native, NativePeer::Core(_)) {
            self.preferences.desired_changed();
        }
        Ok(())
    }
    pub(super) fn disconnect_native(&mut self, native: NativePeer<'id>) -> Result<(), Error> {
        let Some(index) = self.peers.iter().position(|peer| peer.native == native) else {
            return Ok(());
        };
        let peer = self.peers.remove(index);
        // The actual TRANSPORT epoch keeps admitted registrations even when the
        // corresponding CORE endpoint disappears.
        if matches!(native, NativePeer::Core(_)) {
            self.preferences.desired_changed();
        }
        if self.closing {
            return Ok(());
        }
        let owner = self.owner.as_mut().ok_or(Fault::NotReady)?;
        self.jobs.retain_live(owner.jobs().map(|info| info.job));
        // No replacement endpoint inherits this original unadmitted job choice.
        self.jobs.disarm_where(|job| {
            if job.target == Some(native) {
                owner.cancel_job(job.job)?;
                return Ok(true);
            }
            Ok(false)
        })?;
        if !self.peers.iter().any(|other| other.token == peer.token) {
            owner.disconnect_peer(peer.token)?;
        }
        self.jobs.retain_live(owner.jobs().map(|info| info.job));
        if self.peers.is_empty() {
            self.neighbours.empty();
        } else {
            self.neighbours.resume();
        }
        Ok(())
    }
    pub(super) fn disconnect_core_peers(&mut self) -> Result<(), Error> {
        while let Some(native) = self
            .peers
            .iter()
            .find_map(|peer| matches!(peer.native, NativePeer::Core(_)).then_some(peer.native))
        {
            self.disconnect_native(native)?;
        }
        Ok(())
    }
    pub(super) fn update_estimate(&mut self) -> Result<(), Error> {
        let ip = self
            .ip
            .as_ref()
            .map(|source| (source.network_size() as f64).max(2.0f64.sqrt()).log2());
        let log2 = match (self.core_estimate, ip) {
            (Some(core), Some(ip)) => {
                let maximum = core.max(ip);
                maximum + (2.0f64.powf(core - maximum) + 2.0f64.powf(ip - maximum)).log2()
            }
            (Some(core), None) => core,
            (None, Some(ip)) => ip,
            (None, None) => 0.5,
        };
        if let Some(owner) = self.owner.as_mut() {
            owner.set_policy(network::Policy {
                estimate: gnunet_dht::routing::Estimate::new(log2)?,
            });
            self.neighbours.resume();
        }
        Ok(())
    }
    pub(super) fn ingest_native(
        &mut self,
        native: NativePeer<'id>,
        wire: &[u8],
        anchor: Anchor,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let frame = Frame::decode(wire)?;
        let packet = match PeerPacket::from_frame(frame) {
            Ok(packet) => Some(packet),
            Err(Fault::Unsupported) => None,
            Err(error) => return Err(error.into()),
        };
        if packet.is_some_and(|packet| packet.options().contains(RouteOptions::RECORD_ROUTE))
            && !self.native_identity_matches(native)
        {
            // Frame-level refusal: a valid old-local recipient signature cannot
            // be extended under the current PILS signer. The carrier stays live.
            return Err(Error(Arc::new(Cause::Identity)));
        }
        let token = self
            .peers
            .iter()
            .find(|peer| peer.native == native)
            .ok_or(Fault::Stale)?
            .token;
        if frame.header().message_type() == mt::DHT_P2P_HELLO {
            self.discovery
                .observe(wire, Some(native.identity().0), anchor.now, true)?;
            self.report.hello_observations = self.report.hello_observations.saturating_add(1);
            return Ok(());
        }
        let mut blocks = self.block_work.plugins(&self.blocks, self.limits.hello);
        let owner = self.owner.as_mut().ok_or(Fault::NotReady)?;
        let packet = packet.ok_or(Fault::Unsupported)?;
        let outcome = owner.ingest_peer_packet(token, packet, anchor.now, &mut blocks, entropy)?;
        self.sync_jobs(anchor)?;
        let hello = match (outcome, packet.message()) {
            (network::Outcome::Put, PeerMessage::Put(message)) => {
                (message.block_type == BlockType::DHT_HELLO.0).then_some(message.payload)
            }
            (
                network::Outcome::Result | network::Outcome::UnmatchedResult,
                PeerMessage::Result(message),
            ) => (message.block_type == BlockType::DHT_HELLO.0).then_some(message.payload),
            _ => None,
        };
        if let Some(payload) = hello {
            if self.limits.try_connect {
                self.discovery.observe_block(payload, anchor.now)?;
            }
            self.report.hello_observations = self.report.hello_observations.saturating_add(1);
        }
        Ok(())
    }
    pub(super) fn target_for(
        &self,
        job: Job<'id>,
        peer: network::Peer<'id>,
        length: usize,
        tracked: bool,
    ) -> Result<Option<NativePeer<'id>>, Error> {
        let original = self.jobs.get(job)?;
        if let Some(target) = original.target {
            return if self
                .peers
                .iter()
                .any(|row| row.token == peer && row.native == target)
            {
                Ok((!tracked || self.native_identity_matches(target)).then_some(target))
            } else {
                Err(Fault::Stale.into())
            };
        }
        Ok(self
            .peers
            .iter()
            .find(|row| {
                row.token == peer
                    && (!tracked || self.native_identity_matches(row.native))
                    && self.frame_fits(row.native, length)
            })
            .map(|row| row.native))
    }
    pub(super) fn cancel_sign_target(
        &mut self,
        target: signer::Target<'id>,
        retired: bool,
    ) -> Result<(), Error> {
        match target {
            signer::Target::Path(job) => {
                let owner = self.owner.as_mut().ok_or(Fault::NotReady)?;
                if !retired {
                    owner.cancel_job(job)?;
                    self.jobs.disarm(job);
                } else {
                    owner.retired(job)?;
                    self.jobs.remove(job);
                }
            }
            signer::Target::OwnHello(revision) => {
                if retired {
                    self.own_hello.abandon(revision)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn refresh_own_hello(&mut self, now: u64) -> Result<bool, Error> {
        let Some(ip) = self.ip.as_ref() else {
            return Ok(false);
        };
        if !ip.addresses_current() {
            return Ok(false);
        }
        let Some(announcement) = self.signer.announcement() else {
            return Ok(false);
        };
        self.own_hello
            .refresh(
                announcement,
                ip.address_urls(),
                AbsoluteTime::from_micros(now),
            )
            .map_err(Into::into)
    }
}

pub(super) fn hint<'id>(
    ip: &mut Option<crate::ip::Client<'id>>,
    transport: &mut Option<Application>,
    report: &mut Report,
    peer: [u8; 32],
    address: &[u8],
    bound: Bound,
) -> Result<bool, Error> {
    if address.starts_with(b"ip+udp://") {
        if let Some(ip) = ip {
            match ip.try_connect(peer, address) {
                Ok(_) => return Ok(true),
                Err(crate::ip::Error::Protocol(
                    Fault::WouldBlock | Fault::Capacity | Fault::NotReady | Fault::Closed,
                )) => return Ok(false),
                Err(
                    error @ crate::ip::Error::Protocol(
                        Fault::InvalidInput
                        | Fault::Malformed
                        | Fault::Unsupported
                        | Fault::TooLarge,
                    ),
                ) => {
                    report.record(Cause::Ip(error));
                    return Ok(true);
                }
                Err(error) => return Err(error.into()),
            }
        }
        return Ok(true);
    }
    if let Some(transport) = transport {
        if !transport.idle() {
            return Ok(false);
        }
        transport.hint(peer, address, transport_bounds(bound)?)?;
    }
    Ok(true)
}

impl<'id> Server<'id> {
    pub(super) fn ip_event(&mut self, event: crate::ip::Event<'id>) -> Result<Event, Error> {
        match event {
            crate::ip::Event::Connected(peer) => {
                if !self.closing {
                    self.connect_native(NativePeer::Ip(peer))?;
                }
                Ok(Event::Activity(Provider::Ip))
            }
            crate::ip::Event::Disconnected { peer, .. } => {
                self.disconnect_native(NativePeer::Ip(peer))?;
                Ok(Event::Activity(Provider::Ip))
            }
            crate::ip::Event::Message(packet) => {
                if !self.closing {
                    if self.ip_input.is_some() {
                        return Err(Fault::Capacity.into());
                    }
                    self.ip_input = Some(packet);
                }
                Ok(Event::Activity(Provider::Ip))
            }
            crate::ip::Event::Finished {
                send,
                peer,
                outcome,
                written,
                ..
            } => {
                let index = self
                    .sends
                    .iter()
                    .position(|original| original.matches_ip(peer, send))
                    .ok_or(Fault::Stale)?;
                let original = self.sends.remove(index);
                if matches!(outcome, crate::ip::Outcome::Written) {
                    self.report.ip_written = self.report.ip_written.saturating_add(1);
                }
                if let crate::ip::Outcome::Failed(error) = &outcome {
                    self.report.record(Cause::IpIo(error.clone()));
                }
                Ok(Event::Send(SendFact {
                    job: original.job.map_or(0, Job::diagnostic),
                    peer: peer.identity().0,
                    provider: Provider::Ip,
                    outcome: crate::SendOutcome::Ip(outcome),
                    written,
                    frame_bytes: original.frame_bytes,
                }))
            }
            crate::ip::Event::AddressesChanged { .. } => Ok(Event::Activity(Provider::Ip)),
            crate::ip::Event::AddressRefreshFailed(error) => {
                Ok(self.error(Provider::Ip, Cause::Io(error)))
            }
            crate::ip::Event::ReceiveError { local, error } => {
                Ok(self.error(Provider::Ip, Cause::IpReceive { local, error }))
            }
            crate::ip::Event::Discarded { reason, .. } => {
                Ok(self.error(Provider::Ip, Cause::Protocol(reason)))
            }
            crate::ip::Event::Closed => {
                self.ip_input = None;
                self.ip = None;
                self.update_estimate()?;
                if !self.closing && self.core.is_none() {
                    return Err(Fault::Closed.into());
                }
                Ok(Event::Activity(Provider::Ip))
            }
        }
    }
    pub(super) fn ip_close_event(
        &mut self,
        event: crate::ip::Event<'id>,
    ) -> Result<Option<Event>, Error> {
        self.ip_event(event).map(Some)
    }
    pub(super) fn poll_ip_refresh(&mut self, cx: &mut Context<'_>) -> Result<Option<Event>, Error> {
        let Some(ip) = self.ip.as_mut() else {
            return Ok(None);
        };
        let previous = ip.address_revision();
        let event = ip.poll_refresh(cx)?;
        if previous != ip.address_revision()
            && self
                .ip_input
                .as_ref()
                .is_some_and(|packet| ip.route_retired(packet.peer()))
        {
            self.ip_input = None;
        }
        event.map(|event| self.ip_event(event)).transpose()
    }
    pub(super) fn poll_ip(
        &mut self,
        cx: &mut Context<'_>,
        anchor: Anchor,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Event, Error>> {
        if let Some(packet) = self.ip_input.take() {
            let peer = NativePeer::Ip(packet.peer());
            let result = self.ingest_native(peer, packet.frame(), anchor, entropy);
            self.report.ip_received = self.report.ip_received.saturating_add(1);
            drop(packet); // Returns this original receive-buffer loan and credit.
            return Poll::Ready(Ok(match result {
                Ok(()) => Event::Activity(Provider::Ip),
                Err(error) => Event::Error {
                    provider: Provider::Ip,
                    cause: self.record_error(error),
                },
            }));
        }
        let Some(ip) = self.ip.as_mut() else {
            return Poll::Pending;
        };
        match ip.poll_io(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(event)) => Poll::Ready(self.ip_event(event)),
            Poll::Ready(Err(error)) => {
                ip.close();
                if self.core.is_none() {
                    return Poll::Ready(Err(error.into()));
                }
                Poll::Ready(Ok(self.error(Provider::Ip, Cause::Ip(error))))
            }
        }
    }
}

impl Server<'_> {
    pub(super) fn prepare_ip_addresses(&mut self, now: u64) -> Result<(), Error> {
        let Some(ip) = self.ip.as_ref() else {
            return Ok(());
        };
        let actual = (ip.address_revision(), ip.addresses_current());
        if self.ip_addresses_observed != Some(actual) {
            if !actual.1 {
                self.own_hello.withdraw()?;
            }
            self.ip_addresses_observed = Some(actual);
            self.hello_refresh = true;
        }
        if self.hello_refresh && actual.1 {
            self.refresh_own_hello(now)?;
            self.hello_refresh = false;
            self.own_hello_pending = true;
        }
        Ok(())
    }
    pub(super) fn disable_core(&mut self) -> Result<(), Error> {
        if let Some(source) = self.core.as_mut() {
            source.retire();
        }
        self.disconnect_core_peers()?;
        self.core_estimate = None;
        self.update_estimate()?;
        if let Some(mut nse) = self.nse.take() {
            let actual = nse.close();
            self.report.nse_start_bytes = actual.start_bytes;
            self.report.nse_start_written = actual.start_written;
        }
        if let Some(mut transport) = self.transport.take() {
            let actual = transport.close();
            if let Err(error) = self.transport_retired(actual) {
                let cause = self.record_error(error);
                self.events.push_back(Event::Error {
                    provider: Provider::Transport,
                    cause,
                });
            }
        }
        for result in self.discovery.close() {
            match result {
                Ok(Some(event)) => {
                    let event = self.ps_event(event);
                    self.events.push_back(event);
                }
                Ok(None) => {}
                Err(error) => {
                    let event = self.error(Provider::Peerstore, Cause::Port(error));
                    self.events.push_back(event);
                }
            }
        }
        if let Some(core) = self.core.as_mut()
            && let Some(event) = core.client.close()?
        {
            self.close_core_event(event);
        }
        Ok(())
    }
}

impl Server<'_> {
    pub(super) fn frame_fits(&self, native: NativePeer<'_>, length: usize) -> bool {
        match native {
            NativePeer::Core(_) => self
                .core
                .as_ref()
                .is_some_and(|source| length <= source.frame_limit.bytes()),
            NativePeer::Ip(peer) => length <= peer.frame_limit(),
        }
    }
}
