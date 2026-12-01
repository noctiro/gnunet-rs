//! Actual inline CORE effect sink and bounded peer/application coordination.
use super::observations::ChannelObservations;
use super::types::{ChannelBuffers, DiscoveryOwner, Error, Limits, Refusal, Report, Signing};
use crate::{connection as bridge, server};
use gnunet_cadet::{
    connection::{self, Book, Frame, Outcome, Reset},
    peer::{self, ChannelOwner},
    service as app,
    tunnel::{
        context,
        controller::{self, Controller, QueuedControl},
        identity_dh,
    },
};
use gnunet_crypto::Entropy;
use gnunet_types::{Error as ProtocolError, MonoInstant};
use gnunet_wire::official::cadet_peer::{
    ChannelMessage, ENCRYPTED_PREFIX, KX_AUTH_LEN, MAC_LEN, PathPeers, PeerMessage,
};
use std::{num::NonZeroU64, time::Duration};
use tokio::time::Instant;

mod channel;
mod channel_slots;
mod ctn;
mod discovery;
use channel_slots::Slots;
use ctn::{Claim, Claims, Direction, Number, Waiting};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
enum SignedReset<'node, 'book> {
    Idle,
    Needed {
        previous: Option<controller::Generation<'node>>,
    },
    Opening {
        previous: Option<controller::Generation<'node>>,
        route: connection::Route<'book>,
    },
}
impl SignedReset<'_, '_> {
    fn pending(self) -> bool {
        !matches!(self, Self::Idle)
    }
}

pub(super) struct Tunnel<'node, 'store, 'book> {
    pub(super) peer: Option<[u8; 32]>,
    pub(super) owner: Option<Controller<'node, 'store, 'book>>,
    pub(super) free: Option<controller::Stores<'store>>,
    numbers: Option<peer::Numbers>,
    route: Option<connection::Route<'book>>,
    repair: Option<discovery::Repair<'book>>,
    repair_after: MonoInstant,
    reset: SignedReset<'node, 'book>,
    used: MonoInstant,
    ratchet_generation: Option<controller::Generation<'node>>,
    ratchet_at: MonoInstant,
    pub(super) closing: bool,
}

impl Tunnel<'_, '_, '_> {
    fn idle_deadline(&self, idle_micros: u64) -> Option<MonoInstant> {
        self.used.0.checked_add(idle_micros).map(MonoInstant)
    }
}

enum Endpoint<'app, 'node> {
    Opening {
        open: app::Open<'app>,
        expires: MonoInstant,
        hard: Instant,
    },
    Bound {
        binding: app::Binding<'app, 'node>,
        close: Option<app::Close<'app>>,
        delivery: Option<app::PeerDelivery<'app, 'node>>,
    },
}

impl<'app, 'node> Endpoint<'app, 'node> {
    fn channel(&self) -> app::Channel<'app> {
        match self {
            Self::Opening { open, .. } => open.channel(),
            Self::Bound { binding, .. } => binding.channel(),
        }
    }
    fn bound(binding: app::Binding<'app, 'node>) -> Self {
        Self::Bound {
            binding,
            close: None,
            delivery: None,
        }
    }
}

struct Channel<'app, 'node, 'store, 'bytes> {
    owner: Option<ChannelOwner<'node, 'store, 'bytes>>,
    observations: Option<ChannelObservations>,
    free: Option<ChannelBuffers<'store, 'bytes>>,
    number: Option<Number>,
    // Scoped by `number`; the original tunnel allocation is checked before use.
    crypto_epoch: Option<NonZeroU64>,
    endpoint: Option<Endpoint<'app, 'node>>,
    admitted: [Option<app::Admitted<'app, 'node>>; 4],
    closing: bool,
    lost: bool,
}
#[derive(Clone, Copy)]
enum Effect<'node, 'book> {
    Control {
        tunnel: usize,
        queued: QueuedControl<'node, 'book>,
    },
    Channel {
        slot: usize,
        attempt: peer::Attempt<'node>,
        frame: Frame<'book>,
        route: connection::Route<'book>,
    },
    Rejection {
        number: Number,
        frame: Frame<'book>,
    },
}
impl<'book> Effect<'_, 'book> {
    fn frame(self) -> Frame<'book> {
        match self {
            Self::Control { queued, .. } => queued.frame(),
            Self::Channel { frame, .. } | Self::Rejection { frame, .. } => frame,
        }
    }
}
#[derive(Clone, Copy)]
struct Pending<'node, 'book> {
    effect: Effect<'node, 'book>,
    started: bool,
}
#[derive(Clone, Copy)]
struct Held<'book> {
    tunnel: usize,
    allocation: u64,
    route: connection::Route<'book>,
    length: usize,
}

pub(super) struct Deadlines {
    pub(super) canonical: Option<MonoInstant>,
    pub(super) native: Option<Instant>,
    now: MonoInstant,
}

impl Deadlines {
    fn add_canonical(&mut self, at: MonoInstant) {
        // Due work is serviced before waiting. A blocked retry cannot hide a
        // future independent deadline.
        if at > self.now {
            self.canonical = Some(self.canonical.map_or(at, |earlier| earlier.min(at)));
        }
    }

    fn add_native(&mut self, at: Instant) {
        self.native = Some(self.native.map_or(at, |earlier| earlier.min(at)));
    }
}
pub(super) struct State<'node, 'book, 'server, 'app, 'appstore, 'appbytes, 'store, 'bytes, E> {
    pub(super) server: &'server mut server::Server<'app, 'appstore, 'appbytes>,
    contexts: context::Registry<'node>,
    channel_domain: &'node peer::Instance,
    pub(super) tunnels: Vec<Tunnel<'node, 'store, 'book>>,
    channels: Vec<Channel<'app, 'node, 'store, 'bytes>>,
    channel_slots: Slots,
    ctns: Claims,
    pending: Vec<Option<Pending<'node, 'book>>>,
    pub(super) signs: Vec<Option<Signing<'book>>>,
    pub(super) monotime: Option<crate::signing::monotime::Range>,
    pub(super) monotime_notice: bool,
    pub(super) monotime_needed: bool,
    plaintext: &'store mut [u8],
    outgoing_plaintext: &'store mut [u8],
    held: Option<Held<'book>>,
    pub(super) entropy: E,
    pub(super) source: identity_dh::Source<'node>,
    pub(super) limits: Limits,
    pub(super) report: Report,
    pub(super) refusal: Option<Refusal>,
    pub(super) error: Option<ProtocolError>,
    pub(super) closing: bool,
    cursor: usize,
    class: u8,
    next_repair: u64,
}
fn fixed<T>(size: usize, make: impl FnMut() -> T) -> Result<Vec<T>, ProtocolError> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(size)
        .map_err(|_| ProtocolError::Capacity)?;
    result.resize_with(size, make);
    Ok(result)
}
impl<'node, 'book, 'server, 'app, 'appstore, 'appbytes, 'store, 'bytes, E: Entropy>
    State<'node, 'book, 'server, 'app, 'appstore, 'appbytes, 'store, 'bytes, E>
{
    pub(super) fn new(
        server: &'server mut server::Server<'app, 'appstore, 'appbytes>,
        storage: super::Storage<'node, 'store, 'bytes>,
        source: identity_dh::Source<'node>,
        limits: Limits,
        entropy: E,
        now: MonoInstant,
    ) -> Result<Self, Error> {
        let mut tunnels = Vec::new();
        tunnels
            .try_reserve_exact(storage.tunnels.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for free in storage.tunnels {
            tunnels.push(Tunnel {
                peer: None,
                owner: None,
                free: Some(free),
                numbers: None,
                route: None,
                repair: None,
                repair_after: now,
                reset: SignedReset::Idle,
                used: now,
                ratchet_generation: None,
                ratchet_at: now,
                closing: false,
            });
        }
        let mut channels = Vec::new();
        channels
            .try_reserve_exact(storage.channels.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for free in storage.channels {
            channels.push(Channel {
                owner: None,
                observations: None,
                free: Some(free),
                number: None,
                crypto_epoch: None,
                endpoint: None,
                admitted: [None; 4],
                closing: false,
                lost: false,
            });
        }
        Ok(Self {
            server,
            contexts: storage.contexts,
            channel_domain: storage.channel_domain,
            channel_slots: Slots::new(channels.len())?,
            ctns: Claims::new(tunnels.len(), limits.used_channels)?,
            tunnels,
            channels,
            pending: fixed(limits.pending_frames, || None)?,
            signs: fixed(limits.pending_frames, || None)?,
            monotime: None,
            monotime_notice: false,
            monotime_needed: false,
            plaintext: storage.plaintext,
            outgoing_plaintext: storage.outgoing_plaintext,
            held: None,
            entropy,
            source,
            limits,
            report: Report::default(),
            refusal: None,
            error: None,
            closing: false,
            cursor: 0,
            class: 0,
            next_repair: 1,
        })
    }
    pub(super) fn peer_statistics(&self) -> gnunet_cadet::statistics::Snapshot {
        let mut snapshot = self.contexts.statistics();
        snapshot.merge(&self.channel_domain.statistics());
        snapshot
    }
    pub(super) fn channel_observations(&self) -> impl Iterator<Item = &ChannelObservations> + '_ {
        self.channels
            .iter()
            .filter_map(|channel| channel.observations.as_ref())
    }
    fn fail(&mut self, peer: [u8; 32], channel: Option<u32>, reason: ProtocolError) {
        self.report.dropped = self.report.dropped.saturating_add(1);
        if self.refusal.is_none() {
            self.refusal = Some(Refusal {
                peer,
                channel,
                reason,
            });
        }
    }
    fn fault(&mut self, error: ProtocolError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }
    fn tunnel_index(&self, peer: [u8; 32]) -> Option<usize> {
        self.tunnels
            .iter()
            .position(|t| t.peer == Some(peer) && t.owner.is_some() && !t.closing)
    }
    fn ensure_tunnel<const P: usize>(
        &mut self,
        peer: [u8; 32],
        book: &Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<usize, ProtocolError> {
        if let Some(index) = self.tunnel_index(peer) {
            self.tunnels[index].used = now;
            return Ok(index);
        }
        if self.closing {
            return Err(ProtocolError::Closed);
        }
        if self.tunnels.iter().any(|t| t.peer == Some(peer)) {
            return Err(ProtocolError::WouldBlock);
        }
        let index = self
            .tunnels
            .iter()
            .position(|t| t.peer.is_none() && t.free.is_some())
            .ok_or(ProtocolError::Capacity)?;
        let context = self.contexts.allocate(self.server.local_peer(), peer)?;
        let stores = self.tunnels[index]
            .free
            .take()
            .ok_or(ProtocolError::Capacity)?;
        // Stores were prevalidated by Node construction; no IO or secret callback
        // occurs between reserve and this actual constructor.
        let owner = Controller::new_external_identity(
            context,
            self.source,
            book.reset_authority(),
            stores,
            self.limits.tunnel,
            now,
        )?;
        self.tunnels[index].numbers = Some(peer::Numbers::new(&self.server.local_peer(), &peer)?);
        self.tunnels[index].repair = None;
        self.tunnels[index].repair_after = now;
        self.tunnels[index].owner = Some(owner);
        self.tunnels[index].peer = Some(peer);
        self.tunnels[index].used = now;
        self.tunnels[index].closing = false;
        self.tunnels[index].ratchet_generation = None;
        self.tunnels[index].ratchet_at = now;
        self.tunnels[index].reset = SignedReset::Idle;
        self.report.tunnels = self.report.tunnels.saturating_add(1);
        Ok(index)
    }
    fn ensure_route<const P: usize>(
        &mut self,
        index: usize,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        let peer = self.tunnels[index]
            .peer
            .ok_or(ProtocolError::StaleGeneration)?;
        self.refresh_reset(index)?;
        if self.tunnels[index].reset.pending()
            && let Some(route) = book
                .select(peer)
                .or(self.tunnels[index].route.filter(|route| {
                    book.route_info(*route)
                        .is_ok_and(|info| info.phase != connection::Phase::Retired)
                }))
        {
            // A reset CREATE is locally initiated even when its usable path
            // came from an incoming connection through a relay. Preserve the
            // complete endpoint identities; the CORE sender is only first hop.
            let original = book.route_peers(route)?;
            let mut path = [[0; 32]; P];
            let count = original.len();
            if count > P || count < 2 {
                return Err(ProtocolError::Malformed);
            }
            if original.first() == Some(&self.server.local_peer()) {
                path[..count].copy_from_slice(original);
            } else if original.last() == Some(&self.server.local_peer()) {
                for (target, source) in path[..count].iter_mut().zip(original.iter().rev()) {
                    *target = *source;
                }
            } else {
                return Err(ProtocolError::Authentication);
            }
            if path[count - 1] != peer {
                return Err(ProtocolError::Authentication);
            }
            return self.ensure_path(index, book, &path[..count], now, None);
        }
        if book.select(peer).is_some() {
            return Ok(true);
        }
        if self.tunnels[index].route.is_some_and(|route| {
            book.route_info(route)
                .is_ok_and(|info| info.phase != connection::Phase::Retired)
        }) {
            return Ok(false);
        }
        if book.current_neighbor(peer).is_none() {
            return Ok(false);
        }
        let path = [self.server.local_peer(), peer];
        self.ensure_path(index, book, &path, now, None)
    }
    fn ensure_path<const P: usize>(
        &mut self,
        index: usize,
        book: &mut Book<'book, '_, '_, P>,
        path: &[[u8; 32]],
        now: MonoInstant,
        deadline: Option<MonoInstant>,
    ) -> Result<bool, ProtocolError> {
        let peer = self.tunnels[index]
            .peer
            .ok_or(ProtocolError::StaleGeneration)?;
        self.refresh_reset(index)?;
        let requested_reset = self.tunnels[index].reset.pending();
        if !requested_reset && book.select(peer).is_some() {
            return Ok(true);
        }
        let previous_route = match self.tunnels[index].reset {
            SignedReset::Opening { route, .. } => Some(route),
            SignedReset::Needed { .. } => None,
            SignedReset::Idle => self.tunnels[index].route,
        };
        if previous_route.is_some_and(|r| {
            book.route_info(r)
                .is_ok_and(|i| i.phase != connection::Phase::Retired)
        }) {
            return Ok(false);
        }
        if requested_reset && book.available_routes() == 0 {
            return Ok(false);
        }
        let owner = self.tunnels[index]
            .owner
            .as_ref()
            .ok_or(ProtocolError::StaleGeneration)?;
        let reset =
            requested_reset || owner.scope().local() > peer && owner.snapshot().confirmed.is_none();
        let sign_slot = if reset {
            let Some(slot) = self.signs.iter().position(Option::is_none) else {
                return if requested_reset {
                    Ok(false)
                } else {
                    Err(ProtocolError::Capacity)
                };
            };
            Some(slot)
        } else {
            None
        };
        let authentication = if reset {
            let Some(range) = self.monotime.as_mut() else {
                if !self.monotime_needed {
                    self.monotime_notice = true;
                    self.monotime_needed = true;
                }
                return Ok(false);
            };
            match range.take_next() {
                Ok(value) => connection::Authentication::Monotime(value),
                Err(_) => {
                    self.monotime = None;
                    if !self.monotime_needed {
                        self.monotime_notice = true;
                        self.monotime_needed = true;
                    }
                    return Ok(false);
                }
            }
        } else {
            connection::Authentication::Unsigned
        };
        let cid = connection::fresh_connection(&mut self.entropy)?;
        let expires = match deadline {
            Some(deadline) => deadline,
            None => MonoInstant(
                now.0
                    .checked_add(self.limits.opening_micros)
                    .ok_or(ProtocolError::Overflow)?,
            ),
        };
        let opened = book.open_with_deadline(
            PathPeers::new(path),
            cid,
            authentication,
            now,
            Some(expires),
        )?;
        self.tunnels[index].route = Some(opened.route);
        if requested_reset {
            let previous = match self.tunnels[index].reset {
                SignedReset::Needed { previous } | SignedReset::Opening { previous, .. } => {
                    previous
                }
                SignedReset::Idle => return Err(ProtocolError::Conflict),
            };
            self.tunnels[index].reset = SignedReset::Opening {
                previous,
                route: opened.route,
            };
        }
        if let (Some(slot), Some(request)) = (sign_slot, opened.sign) {
            self.signs[slot] = Some(Signing { request, expires });
        }
        Ok(false)
    }
    fn drive_initial(&mut self, index: usize, now: MonoInstant) -> Result<(), ProtocolError> {
        let owner = self.tunnels[index]
            .owner
            .as_mut()
            .ok_or(ProtocolError::StaleGeneration)?;
        let snapshot = owner.snapshot();
        if !snapshot.closed
            && snapshot.candidate.is_none()
            && (snapshot.confirmed.is_none() || snapshot.traffic_paused)
        {
            let event = owner.request(owner.scope(), now, &mut self.entropy)?;
            self.control_event(index, event)?;
        }
        Ok(())
    }
    fn control_event(
        &mut self,
        index: usize,
        event: controller::Event<'node>,
    ) -> Result<(), ProtocolError> {
        if matches!(event, controller::Event::NeedSignedReset)
            && matches!(self.tunnels[index].reset, SignedReset::Idle)
        {
            let previous = self.tunnels[index]
                .owner
                .as_ref()
                .ok_or(ProtocolError::NotReady)?
                .snapshot()
                .confirmed;
            self.tunnels[index].reset = SignedReset::Needed { previous };
        }
        self.refresh_reset(index)
    }
    fn refresh_reset(&mut self, index: usize) -> Result<(), ProtocolError> {
        let previous = match self.tunnels[index].reset {
            SignedReset::Idle => return Ok(()),
            SignedReset::Needed { previous } | SignedReset::Opening { previous, .. } => previous,
        };
        let snapshot = self.tunnels[index]
            .owner
            .as_ref()
            .ok_or(ProtocolError::NotReady)?
            .snapshot();
        if snapshot.confirmed.is_some()
            && snapshot.confirmed != previous
            && !snapshot.traffic_paused
        {
            self.tunnels[index].reset = SignedReset::Idle;
        }
        Ok(())
    }
    fn app_index(&self, channel: app::Channel<'app>) -> Option<usize> {
        let slot = self.channel_slots.candidate(channel)?;
        self.channels[slot]
            .endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.channel() == channel)
            .then_some(slot)
    }
    fn install_channel(
        &mut self,
        slot: usize,
        number: Number,
        owner: ChannelOwner<'node, 'store, 'bytes>,
        endpoint: Endpoint<'app, 'node>,
        now: MonoInstant,
    ) {
        self.channel_slots.attach(slot, endpoint.channel());
        let observations = ChannelObservations::new(owner.address(), number.allocation);
        self.channels[slot] = Channel {
            owner: Some(owner),
            observations: Some(observations),
            free: None,
            number: Some(number),
            crypto_epoch: None,
            endpoint: Some(endpoint),
            admitted: [None; 4],
            closing: false,
            lost: false,
        };
        self.tunnels[number.tunnel].used = now;
        self.report.channels = self.report.channels.saturating_add(1);
    }
    fn prepare_ratchet(
        &mut self,
        index: usize,
        now: MonoInstant,
    ) -> Result<MonoInstant, ProtocolError> {
        let next = MonoInstant(
            now.0
                .checked_add(self.limits.ratchet_micros)
                .ok_or(ProtocolError::Overflow)?,
        );
        let tunnel = &mut self.tunnels[index];
        let owner = tunnel.owner.as_mut().ok_or(ProtocolError::NotReady)?;
        let Some(generation) = owner.snapshot().confirmed else {
            return Ok(next);
        };
        if tunnel.ratchet_generation != Some(generation) {
            tunnel.ratchet_generation = Some(generation);
            tunnel.ratchet_at = next;
        }
        if let Some(snapshot) = owner.crypto_snapshot()
            && snapshot.ratchet_allowed
            && !snapshot.ratchet_pending
            && (snapshot.sent.saturating_add(1) >= self.limits.ratchet_messages
                || now >= tunnel.ratchet_at)
        {
            owner.request_ratchet(owner.scope())?;
        }
        Ok(next)
    }
    fn ratchet_sealed(&mut self, index: usize, was_pending: bool, next: MonoInstant) {
        if was_pending
            && self.tunnels[index]
                .owner
                .as_ref()
                .and_then(|o| o.crypto_snapshot())
                .is_some_and(|s| !s.ratchet_pending)
        {
            self.tunnels[index].ratchet_at = next;
        }
    }
    fn queue_rejection<const P: usize>(
        &mut self,
        number: Number,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<(), ProtocolError> {
        let slot = self
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(ProtocolError::Capacity)?;
        let tunnel = number.tunnel;
        let next_ratchet = self.prepare_ratchet(tunnel, now)?;
        let owner = self.tunnels[tunnel]
            .owner
            .as_mut()
            .filter(|owner| owner.scope().allocation() == number.allocation)
            .ok_or(ProtocolError::StaleGeneration)?;
        let ratchet = owner.crypto_snapshot().is_some_and(|s| s.ratchet_pending);
        self.ctns.begin_rejection(number)?;
        let frame =
            match owner.reject_channel(owner.scope(), number.wire, book, now, &mut self.entropy) {
                Ok(frame) => frame,
                Err(error) => {
                    self.ctns.finish_rejection(number)?;
                    return Err(error);
                }
            };
        self.ratchet_sealed(tunnel, ratchet, next_ratchet);
        self.pending[slot] = Some(Pending {
            effect: Effect::Rejection { number, frame },
            started: false,
        });
        Ok(())
    }
    fn incoming<const P: usize>(
        &mut self,
        number: Number,
        challenge: [u8; 64],
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<(), ProtocolError> {
        let scope = self.tunnels[number.tunnel]
            .owner
            .as_ref()
            .filter(|owner| owner.scope().allocation() == number.allocation)
            .ok_or(ProtocolError::StaleGeneration)?
            .scope();
        let expected_side = if scope.peer() > self.server.local_peer() {
            peer::NUMBER_SIDE_BIT
        } else {
            0
        };
        if number.wire & !(peer::NUMBER_SIDE_BIT - 1) != expected_side {
            return Err(ProtocolError::Malformed);
        }
        if matches!(self.ctns.get(number), Some(Claim::Rejection(_))) {
            return self.queue_rejection(number, book, now);
        }
        let Some(port) = self.server.resolve_port_challenge(&challenge) else {
            self.ctns.wait(Waiting::new(number, challenge, now)?)?;
            self.report.loose_retained = self.report.loose_retained.saturating_add(1);
            self.tunnels[number.tunnel].used = now;
            return Ok(());
        };
        self.ctns.reserve_channel(number, Direction::Incoming)?;
        let slot = self.bind_incoming(number, challenge, port, now, None)?;
        self.ctns.insert_channel(number, slot, Direction::Incoming);
        Ok(())
    }
    fn bind_incoming(
        &mut self,
        number: Number,
        challenge: [u8; 64],
        port: [u8; 64],
        now: MonoInstant,
        bound: Option<(MonoInstant, Instant)>,
    ) -> Result<usize, ProtocolError> {
        if bound.is_some_and(|(expires, hard)| now >= expires || Instant::now() >= hard) {
            return Err(ProtocolError::Deadline);
        }
        let scope = self.tunnels[number.tunnel]
            .owner
            .as_ref()
            .filter(|owner| owner.scope().allocation() == number.allocation)
            .ok_or(ProtocolError::StaleGeneration)?
            .scope();
        let remote = scope.peer();
        let slot = self.channel_slots.reserve()?;
        let buffers = self.channels[slot]
            .free
            .take()
            .ok_or(ProtocolError::Capacity)?;
        let address = peer::Address {
            channel: number.wire,
            local_peer: self.server.local_peer(),
            remote_peer: remote,
            port,
        };
        let mut peer = match ChannelOwner::allocate(
            self.channel_domain,
            address,
            buffers,
            Some(challenge),
            now,
            self.limits.channel,
        ) {
            Ok(owner) => owner,
            Err(r) => {
                self.channels[slot].free = Some(r.value);
                return Err(r.reason);
            }
        };
        if bound.is_some_and(|(expires, hard)| now >= expires || Instant::now() >= hard) {
            peer.retire()?;
            self.channels[slot].free = Some(peer.into_buffers().map_err(|r| r.reason)?);
            return Err(ProtocolError::Deadline);
        }
        let binding = match self.server.accept_peer(&mut peer) {
            Ok(binding) => binding,
            Err(reason) => {
                peer.retire()?;
                self.channels[slot].free = Some(peer.into_buffers().map_err(|r| r.reason)?);
                return Err(reason);
            }
        };
        self.install_channel(slot, number, peer, Endpoint::bound(binding), now);
        Ok(slot)
    }
    fn service_loose(&mut self, now: MonoInstant) -> Result<bool, ProtocolError> {
        for offset in 0..self.ctns.waiting_count() {
            let (index, original) = self.ctns.waiting_after(offset);
            let tunnel = &self.tunnels[original.number.tunnel];
            let current = !tunnel.closing
                && tunnel.owner.as_ref().is_some_and(|owner| {
                    let scope = owner.scope();
                    scope.allocation() == original.number.allocation
                        && scope.is_live()
                        && !owner.snapshot().closed
                });
            let expired = original.expired(now);
            if self.closing || !current || expired {
                if expired {
                    self.report.loose_expired = self.report.loose_expired.saturating_add(1);
                }
                // Official closed-port timeout is local removal, not DESTROY.
                self.ctns.forget_wait(index)?;
                self.ctns.resume_waits_at(index);
                return Ok(true);
            }
            let Some(port) = self.server.resolve_port_challenge(&original.challenge) else {
                continue;
            };
            let original = *original;
            match self.bind_incoming(
                original.number,
                original.challenge,
                port,
                now,
                Some((original.expires, original.hard)),
            ) {
                Ok(slot) => {
                    // The same CTN lease now belongs to the actual peer owner.
                    self.report.loose_bound = self.report.loose_bound.saturating_add(1);
                    self.ctns.bind_wait(index, slot)?;
                    self.ctns.resume_waits_at(index);
                    return Ok(true);
                }
                Err(ProtocolError::Capacity | ProtocolError::WouldBlock) => {}
                Err(ProtocolError::Deadline) => {
                    self.report.loose_expired = self.report.loose_expired.saturating_add(1);
                    self.ctns.forget_wait(index)?;
                    self.ctns.resume_waits_at(index);
                    return Ok(true);
                }
                Err(reason) => return Err(reason),
            }
        }
        self.ctns.advance_waits();
        Ok(false)
    }
    fn consume_held<const P: usize>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        let Some(held) = self.held else {
            return Ok(false);
        };
        let Some(tunnel) = self.tunnels.get(held.tunnel).and_then(|t| t.owner.as_ref()) else {
            self.clear_held();
            return Ok(true);
        };
        let remote = tunnel.scope().peer();
        if tunnel.scope().allocation() != held.allocation || tunnel.snapshot().closed {
            self.clear_held();
            return Ok(true);
        }
        let message = match ChannelMessage::decode(&self.plaintext[..held.length]) {
            Ok(message) => message,
            Err(reason) => {
                self.fail(remote, None, reason);
                self.clear_held();
                return Ok(true);
            }
        };
        let channel = match message {
            ChannelMessage::Open { channel, .. }
            | ChannelMessage::OpenAck { channel, .. }
            | ChannelMessage::Destroy { channel, .. }
            | ChannelMessage::Data { channel, .. }
            | ChannelMessage::DataAck { channel, .. } => channel,
            ChannelMessage::KeepAlive => {
                self.clear_held();
                return Ok(true);
            }
        };
        let number = Number::new(held.tunnel, tunnel.scope(), channel);
        let claim = self.ctns.get(number);
        if let Some(Claim::Waiting(index)) = claim {
            let original = self.ctns.waiting(index);
            if original.expired(now) {
                // Process this message as new once the original wait expires.
                self.report.loose_expired = self.report.loose_expired.saturating_add(1);
                self.ctns.forget_wait(index)?;
            } else {
                if matches!(message, ChannelMessage::Destroy { .. }) {
                    self.report.loose_destroyed = self.report.loose_destroyed.saturating_add(1);
                    self.ctns.forget_wait(index)?;
                }
                // Duplicate OPEN cannot replace or extend this wait. No
                // listener means there is no payload owner or flow ACK.
                self.clear_held();
                return Ok(true);
            }
        }
        if let Some(Claim::Channel { slot: index, .. }) = claim {
            if self.channels[index].number != Some(number) {
                return Err(ProtocolError::StaleGeneration);
            }
            let result = self.channels[index].receive(
                index,
                &self.pending,
                book,
                message,
                held.route.connection(),
                now,
            );
            match result {
                Ok(_) => {
                    self.tunnels[held.tunnel].used = now;
                    self.clear_held();
                    Ok(true)
                }
                Err(reason @ (ProtocolError::Capacity | ProtocolError::WouldBlock)) => {
                    if let Some(owner) = &self.channels[index].owner {
                        owner.discarded_receive_capacity(owner.scope(), message);
                    }
                    self.fail(remote, Some(channel), reason);
                    self.clear_held();
                    Ok(true)
                }
                Err(reason) => {
                    self.channels[index].closing = true;
                    self.fail(remote, Some(channel), reason);
                    self.clear_held();
                    Ok(true)
                }
            }
        } else if let ChannelMessage::Open { h_port, .. } = message {
            match self.incoming(number, h_port, book, now) {
                Ok(()) => {
                    self.clear_held();
                    Ok(true)
                }
                // CORE is a packet port: capacity loss is consumable, with no
                // invented ACK/proof. Reliable OPEN retries can be admitted later.
                Err(reason) => {
                    let peer = self.tunnels[held.tunnel]
                        .peer
                        .ok_or(ProtocolError::StaleGeneration)?;
                    self.fail(peer, Some(channel), reason);
                    self.clear_held();
                    Ok(true)
                }
            }
        } else {
            let peer = self.tunnels[held.tunnel]
                .peer
                .ok_or(ProtocolError::StaleGeneration)?;
            if !matches!(
                message,
                ChannelMessage::Destroy { .. } | ChannelMessage::DataAck { .. }
            ) && let Err(reason) = self.queue_rejection(number, book, now)
            {
                self.fail(peer, Some(channel), reason);
            }
            self.clear_held();
            Ok(true)
        }
    }
    fn clear_held(&mut self) {
        if let Some(h) = self.held.take() {
            self.plaintext[..h.length].fill(0)
        }
    }
    fn outgoing<const P: usize>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        if self.closing {
            return Ok(false);
        }
        let Some(open) = self.server.next_open() else {
            return Ok(false);
        };
        let info = self.server.channel_info(open.channel())?;
        let available = (|| {
            let hard = Instant::now()
                .checked_add(Duration::from_micros(self.limits.opening_micros))
                .ok_or(ProtocolError::Overflow)?;
            let expires = MonoInstant(
                now.0
                    .checked_add(self.limits.opening_micros)
                    .ok_or(ProtocolError::Overflow)?,
            );
            let slot = self.channel_slots.reserve()?;
            let tunnel = self.ensure_tunnel(info.peer, book, now)?;
            let tunnel_state = &mut self.tunnels[tunnel];
            let scope = tunnel_state
                .owner
                .as_ref()
                .ok_or(ProtocolError::NotReady)?
                .scope();
            let numbers = tunnel_state
                .numbers
                .as_mut()
                .ok_or(ProtocolError::NotReady)?;
            let number = loop {
                let number = Number::new(tunnel, scope, numbers.allocate()?);
                // Unknown input may already have queued a rejection for this CTN.
                if self.ctns.get(number).is_none() {
                    break number;
                }
            };
            self.ctns.reserve_channel(number, Direction::Outgoing)?;
            Ok((
                slot,
                number,
                Endpoint::Opening {
                    open,
                    expires,
                    hard,
                },
            ))
        })();
        let (slot, number, endpoint) = match available {
            Ok(available) => available,
            Err(reason) => {
                self.server.open_failed(open)?;
                self.report.failed_opens = self.report.failed_opens.saturating_add(1);
                self.fail(info.peer, None, reason);
                return Ok(true);
            }
        };
        let buffers = self.channels[slot]
            .free
            .take()
            .ok_or(ProtocolError::Capacity)?;
        let owner = match ChannelOwner::allocate(
            self.channel_domain,
            peer::Address {
                channel: number.wire,
                local_peer: self.server.local_peer(),
                remote_peer: info.peer,
                port: info.port,
            },
            buffers,
            None,
            now,
            self.limits.channel,
        ) {
            Ok(o) => o,
            Err(r) => {
                self.channels[slot].free = Some(r.value);
                self.server.open_failed(open)?;
                self.report.failed_opens = self.report.failed_opens.saturating_add(1);
                self.fail(info.peer, Some(number.wire), r.reason);
                return Ok(true);
            }
        };
        self.install_channel(slot, number, owner, endpoint, now);
        self.ctns.insert_channel(number, slot, Direction::Outgoing);
        self.drive_initial(number.tunnel, now)?;
        let _ready = self.ensure_route(number.tunnel, book, now)?;
        Ok(true)
    }
    fn application(&mut self, now: MonoInstant) -> Result<bool, ProtocolError> {
        if let Some(open) = self.server.canceling_open() {
            if let Some(index) = self.app_index(open.channel()) {
                self.channels[index].closing = true;
            } else {
                self.server.open_failed(open)?;
                return Ok(true);
            }
        }
        if let Some(effect) = self.server.next_close() {
            let index = self
                .app_index(effect.channel())
                .ok_or(ProtocolError::StaleGeneration)?;
            let c = &mut self.channels[index];
            let Some(Endpoint::Bound { close, .. }) = &mut c.endpoint else {
                return Err(ProtocolError::StaleGeneration);
            };
            *close = Some(effect);
            c.closing = true;
            return Ok(true);
        }
        if let Some(effect) = self.server.next_receive_done() {
            let index = self
                .app_index(effect.channel())
                .ok_or(ProtocolError::StaleGeneration)?;
            let c = &mut self.channels[index];
            let Some(Endpoint::Bound { delivery, .. }) = &mut c.endpoint else {
                return Err(ProtocolError::StaleGeneration);
            };
            self.server.peer_receive_done(
                effect,
                delivery.ok_or(ProtocolError::StaleGeneration)?,
                c.owner.as_mut().ok_or(ProtocolError::StaleGeneration)?,
            )?;
            *delivery = None;
            self.report.receive_done = self.report.receive_done.saturating_add(1);
            return Ok(true);
        }
        if let Some(sending) = self.server.next_send_where(|sending| {
            let Some(index) = self.app_index(sending.effect.channel()) else {
                return false;
            };
            let channel = &self.channels[index];
            !channel.closing
                && !channel.lost
                && matches!(channel.endpoint, Some(Endpoint::Bound { .. }))
                && channel.admitted.iter().any(Option::is_none)
                && channel.owner.as_ref().is_some_and(|owner| {
                    owner.phase() == peer::Phase::Ready && owner.available_send() != 0
                })
        }) {
            let Some(index) = self.app_index(sending.effect.channel()) else {
                return Err(ProtocolError::StaleGeneration);
            };
            let c = &mut self.channels[index];
            if c.closing {
                return Ok(false);
            }
            let Some(Endpoint::Bound { binding, .. }) = &c.endpoint else {
                return Err(ProtocolError::NotReady);
            };
            let slot = c
                .admitted
                .iter()
                .position(Option::is_none)
                .ok_or(ProtocolError::Capacity)?;
            let owner = c.owner.as_mut().ok_or(ProtocolError::NotReady)?;
            if owner.available_send() == 0 {
                return Ok(false);
            }
            let effect = sending.effect;
            let admitted = self.server.admit_send(effect, *binding, owner, now)?;
            c.admitted[slot] = Some(admitted);
            self.report.admitted = self.report.admitted.saturating_add(1);
            return Ok(true);
        }
        Ok(false)
    }
    fn service_channel(&mut self, index: usize, now: MonoInstant) -> Result<bool, ProtocolError> {
        let c = &mut self.channels[index];
        let Some(owner) = &mut c.owner else {
            return Ok(false);
        };
        // Native expiry/source detach may already have retired the exact pure
        // application endpoint before this class gets its next turn. Do not
        // misapply a subsequently observed peer completion as fresh local credit.
        if !c.closing {
            c.closing = match &c.endpoint {
                Some(Endpoint::Bound { binding, .. }) => self
                    .server
                    .channel_info(binding.channel())
                    .is_ok_and(|info| info.phase == app::Phase::Closing),
                Some(Endpoint::Opening {
                    open,
                    expires,
                    hard,
                }) => {
                    now >= *expires
                        || Instant::now() >= *hard
                        || !self
                            .server
                            .channel_info(open.channel())
                            .is_ok_and(|info| info.phase == app::Phase::Opening)
                }
                None => false,
            };
        }
        if owner.phase() == peer::Phase::Closed {
            c.closing = true;
            c.lost = true;
        }
        if !c.closing
            && owner.phase() == peer::Phase::Ready
            && let Some(Endpoint::Opening { open, .. }) = c.endpoint
        {
            let binding = self.server.peer_opened(open, owner)?;
            c.endpoint = Some(Endpoint::bound(binding));
            return Ok(true);
        }
        for slot in 0..c.admitted.len() {
            if let Some(admitted) = c.admitted[slot]
                && owner.completion_for(admitted.send()).is_ok()
            {
                if !c.closing {
                    let outcome = self.server.send_completed(admitted, owner)?;
                    if outcome == peer::Outcome::PeerAccepted {
                        self.report.peer_accepted = self.report.peer_accepted.saturating_add(1);
                    } else {
                        c.closing = true;
                        c.lost = true;
                    }
                }
                owner.release_send(admitted.send())?;
                c.admitted[slot] = None;
                return Ok(true);
            }
        }
        if c.closing {
            let number = c.number.ok_or(ProtocolError::StaleGeneration)?;
            if owner.pending().is_some() {
                return Ok(false);
            }
            if owner.phase() != peer::Phase::Closed {
                if self.closing
                    || c.lost
                    || (owner.phase() == peer::Phase::Opening
                        && self.tunnels[number.tunnel]
                            .owner
                            .as_ref()
                            .is_none_or(|t| t.snapshot().confirmed.is_none()))
                {
                    owner.retire()?;
                    return Ok(true);
                }
                if owner.phase() != peer::Phase::Closing {
                    owner.close()?;
                    return Ok(true);
                }
                return Ok(false);
            }
            if let Some(done) = owner.completion() {
                owner.release_send(done.send)?;
                return Ok(true);
            }
            if c.admitted.iter().any(Option::is_some) {
                return Ok(false);
            }
            if let Some(endpoint) = &c.endpoint {
                match endpoint {
                    Endpoint::Opening { open, .. } => {
                        self.server.open_failed(*open)?;
                        self.report.failed_opens = self.report.failed_opens.saturating_add(1);
                    }
                    Endpoint::Bound {
                        binding,
                        close: Some(effect),
                        ..
                    } => {
                        self.server.peer_closed(*effect, *binding, owner)?;
                    }
                    Endpoint::Bound {
                        binding,
                        close: None,
                        ..
                    } => {
                        // Actual peer/tunnel loss precedes the local close effect.
                        self.server.peer_lost(*binding, owner)?;
                        return Ok(true);
                    }
                }
                self.channel_slots.detach(index, endpoint.channel());
                c.endpoint = None;
                return Ok(true);
            }
            let owner = c.owner.take().ok_or(ProtocolError::NotReady)?;
            c.free = Some(match owner.into_buffers() {
                Ok(buffers) => buffers,
                Err(refused) => {
                    c.owner = Some(refused.value);
                    return Err(refused.reason);
                }
            });
            // Only the actual buffer return releases the CTN and row for reuse.
            self.ctns.retire_channel(number, index)?;
            self.channel_slots.recycle(index);
            c.number = None;
            if let Some(observations) = &mut c.observations {
                observations.owner_returned = true;
            }
            c.closing = false;
            c.lost = false;
            return Ok(true);
        }
        if let Some(Endpoint::Bound {
            binding, delivery, ..
        }) = &mut c.endpoint
            && delivery.is_none()
            && owner.peek_delivery().is_some()
        {
            match self.server.receive_peer(*binding, owner) {
                Ok(incoming) => {
                    *delivery = Some(incoming);
                    return Ok(true);
                }
                Err(ProtocolError::Capacity | ProtocolError::WouldBlock) => {}
                Err(ProtocolError::Closed | ProtocolError::TooLarge | ProtocolError::Malformed) => {
                    c.closing = true;
                    return Ok(true);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
    fn output_channel<const P: usize>(
        &mut self,
        index: usize,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        let channel = &mut self.channels[index];
        let Some(owner) = channel.owner.as_mut() else {
            return Ok(false);
        };
        if owner.pending().is_some() || (channel.closing && owner.phase() == peer::Phase::Closed) {
            return Ok(false);
        }
        let number = channel.number.ok_or(ProtocolError::StaleGeneration)?;
        let tunnel = number.tunnel;
        let Some(controller) = self.tunnels[tunnel].owner.as_ref() else {
            return Ok(false);
        };
        let scope = controller.scope();
        if scope.allocation() != number.allocation {
            return Err(ProtocolError::StaleGeneration);
        }
        let Some(epoch) = controller.outbound_epoch() else {
            return Ok(false);
        };
        let reannounce =
            !channel.closing && !owner.is_listener() && channel.crypto_epoch != Some(epoch);
        if !reannounce && owner.next_wakeup().is_none_or(|at| at > now) {
            return Ok(false);
        }
        let Some(route) = book.select(scope.peer()) else {
            return Ok(false);
        };
        if reannounce {
            owner.tunnel_up(now)?;
            channel.crypto_epoch = Some(epoch);
        }
        if !book.payload_capacity(
            route,
            super::channel_plaintext_bytes(self.limits.channel.payload_bytes)?
                .checked_add(ENCRYPTED_PREFIX + MAC_LEN)
                .ok_or(ProtocolError::Overflow)?,
        )? {
            return Ok(false);
        }
        let Some(slot) = self.pending.iter().position(Option::is_none) else {
            return Ok(false);
        };
        let next_ratchet = self.prepare_ratchet(tunnel, now)?;
        let application = self.channels[index]
            .endpoint
            .as_ref()
            .map(Endpoint::channel);
        let owner = self.channels[index]
            .owner
            .as_mut()
            .ok_or(ProtocolError::NotReady)?;
        let plain = &mut *self.outgoing_plaintext;
        let Some(prepared) = owner.prepare_next(now, plain)? else {
            return Ok(false);
        };
        let attempt = prepared.attempt();
        let used = prepared.bytes().len();
        let kind = prepared.bytes().get(2..4).ok_or(ProtocolError::Malformed)?;
        if let Some(application) = application
            && self
                .server
                .consume_peer_drop(application, [kind[0], kind[1]])?
        {
            // No cipher/nonce, Book frame, CORE prefix or peer ACK exists.
            // Consume this original attempt only; reliable DATA/OPEN retains
            // its existing payload/MID and bounded retry clock.
            owner.settle(attempt, peer::Emission::Dropped, now)?;
            plain[..used].fill(0);
            self.report.diagnostic_drops = self.report.diagnostic_drops.saturating_add(1);
            return Ok(true);
        }
        let controller = self.tunnels[tunnel]
            .owner
            .as_mut()
            .ok_or(ProtocolError::NotReady)?;
        let ratchet = controller
            .crypto_snapshot()
            .is_some_and(|s| s.ratchet_pending);
        let queued = match controller.queue_channel(
            controller.scope(),
            owner,
            prepared,
            book,
            now,
            &mut self.entropy,
        ) {
            Ok(s) => s,
            Err(controller::RejectedChannel { reason, prepared }) => {
                owner.discard_attempt(prepared.attempt())?;
                plain[..used].fill(0);
                return if matches!(
                    reason,
                    ProtocolError::NotReady | ProtocolError::WouldBlock | ProtocolError::Capacity
                ) {
                    Ok(false)
                } else {
                    Err(reason)
                };
            }
        };
        plain[..used].fill(0);
        self.ratchet_sealed(tunnel, ratchet, next_ratchet);
        self.pending[slot] = Some(Pending {
            effect: Effect::Channel {
                slot: index,
                attempt,
                frame: queued.frame,
                route: queued.route,
            },
            started: false,
        });
        Ok(true)
    }
    fn output_control<const P: usize>(
        &mut self,
        index: usize,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        let Some(owner) = self.tunnels[index].owner.as_ref() else {
            return Ok(false);
        };
        if !owner.has_control_output() {
            return Ok(false);
        }
        let Some(slot) = self.pending.iter().position(Option::is_none) else {
            return Ok(false);
        };
        let Some(route) = book.select(owner.scope().peer()) else {
            return Ok(false);
        };
        if !book.payload_capacity(route, KX_AUTH_LEN)? {
            return Ok(false);
        }
        let next_ratchet = self.prepare_ratchet(index, now)?;
        let owner = self.tunnels[index]
            .owner
            .as_mut()
            .ok_or(ProtocolError::NotReady)?;
        let ratchet = owner.crypto_snapshot().is_some_and(|s| s.ratchet_pending);
        let mut control = [0; KX_AUTH_LEN];
        let Some(prepared) =
            owner.prepare(owner.scope(), book, now, &mut control, &mut self.entropy)?
        else {
            return Ok(false);
        };
        let frame = match book.queue_payload(
            prepared.attempt().route(),
            PeerMessage::decode(prepared.bytes())?,
            now,
        ) {
            Ok(f) => f,
            Err(reason) => {
                owner.reject_prepared(prepared)?;
                return if matches!(reason, ProtocolError::Capacity | ProtocolError::WouldBlock) {
                    Ok(false)
                } else {
                    Err(reason)
                };
            }
        };
        let queued = match owner.queue_control(prepared, book, frame) {
            Ok(q) => q,
            Err(r) => {
                let reason = r.reason;
                owner.reject_prepared(r.prepared)?;
                book.cancel_frame(frame)?;
                return Err(reason);
            }
        };
        self.ratchet_sealed(index, ratchet, next_ratchet);
        self.pending[slot] = Some(Pending {
            effect: Effect::Control {
                tunnel: index,
                queued,
            },
            started: false,
        });
        Ok(true)
    }
    pub(super) fn management_snapshot<const P: usize>(
        &self,
        book: &Book<'book, '_, '_, P>,
        kind: crate::management::Kind,
    ) -> Result<crate::management::Snapshot, ProtocolError> {
        let mut directory =
            crate::management::Directory::new(self.server.local_peer(), self.limits.management)?;
        for peer in book.known_neighbors() {
            directory.path(&[peer])?;
        }
        for route in book.retained_routes() {
            let info = book.route_info(route)?;
            if info.phase == connection::Phase::Retired {
                continue;
            }
            let path = book.route_peers(route)?;
            if info.position > 0 {
                let mut oriented = Vec::new();
                oriented
                    .try_reserve_exact(info.position)
                    .map_err(|_| ProtocolError::Capacity)?;
                oriented.extend(path[..info.position].iter().rev().copied());
                directory.path(&oriented)?;
            }
            if info.position + 1 < path.len() {
                directory.path(&path[info.position + 1..])?;
            }
            if let Some(peer) = info.expected_peer {
                directory.connection(peer)?;
            }
        }
        for (index, tunnel) in self.tunnels.iter().enumerate() {
            if let Some(owner) = tunnel.owner.as_ref() {
                let channels = self.ctns.endpoint_count(index);
                directory.tunnel(
                    owner.scope().peer(),
                    u32::try_from(channels).map_err(|_| ProtocolError::Overflow)?,
                    owner.management_state(),
                )?;
            }
        }
        directory.snapshot(kind)
    }
    pub(super) fn native_deferred(&mut self, frame: Frame<'book>) {
        if let Some(p) = self
            .pending
            .iter_mut()
            .flatten()
            .find(|p| p.effect.frame() == frame)
        {
            p.started = true;
        }
    }
    pub(super) fn begin_close(&mut self) {
        self.closing = true;
        if let Err(error) = self.ctns.clear_waits() {
            self.fault(error);
        }
        self.clear_held();
        self.plaintext.fill(0);
        self.outgoing_plaintext.fill(0);
        for slot in self.channel_slots.occupied_from(0) {
            let c = &mut self.channels[slot];
            c.closing = true;
            c.lost = true;
        }
        for t in &mut self.tunnels {
            if let Some(o) = t.owner.as_mut() {
                if !o.snapshot().closed
                    && let Err(e) = o.close(o.scope())
                    && self.error.is_none()
                {
                    self.error = Some(e)
                }
                t.closing = true;
            }
        }
    }
    pub(super) fn quiescent(&self) -> bool {
        self.pending.iter().all(Option::is_none)
            && self.ctns.is_empty()
            && self.tunnels.iter().all(|t| t.owner.is_none())
            && self.signs.iter().all(Option::is_none)
            && self.held.is_none()
    }
    pub(super) fn transport_after(
        &self,
        cursor: usize,
    ) -> Option<(usize, super::TransportDemand<'node, 'app>)> {
        if self.closing {
            return None;
        }
        for index in self.channel_slots.occupied_from(cursor) {
            let c = &self.channels[index];
            let Some(number) = c.number else {
                continue;
            };
            let tunnel = &self.tunnels[number.tunnel];
            if c.closing || tunnel.closing {
                continue;
            }
            let Some(tunnel_owner) = tunnel.owner.as_ref() else {
                continue;
            };
            let scope = tunnel_owner.scope();
            let (channel, opening) = match &c.endpoint {
                Some(Endpoint::Opening {
                    open,
                    expires,
                    hard,
                }) => (
                    open.channel(),
                    Some((
                        super::Discovery {
                            owner: DiscoveryOwner::Open(*open),
                            peer: scope.peer(),
                            expires: *expires,
                        },
                        hard.into_std(),
                    )),
                ),
                Some(Endpoint::Bound { binding, .. }) => (binding.channel(), None),
                None => continue,
            };
            if self
                .server
                .channel_info(channel)
                .is_ok_and(|info| matches!(info.phase, app::Phase::Opening | app::Phase::Ready))
            {
                return Some((
                    index + 1,
                    super::TransportDemand {
                        scope,
                        channel: Some(channel),
                        opening,
                    },
                ));
            }
        }
        // A confirmed original tunnel independently retains demand, including
        // while its last app channel drains real terminal debt and through the
        // existing finite idle policy. An unqualified opening placeholder cannot
        // acquire that lifetime after its original app was cancelled.
        let start = cursor.saturating_sub(self.channels.len());
        for index in start..self.tunnels.len() {
            let tunnel = &self.tunnels[index];
            let Some(owner) = &tunnel.owner else {
                continue;
            };
            if tunnel.closing || owner.snapshot().confirmed.is_none() {
                continue;
            }
            return Some((
                self.channels.len() + index + 1,
                super::TransportDemand {
                    scope: owner.scope(),
                    channel: None,
                    opening: None,
                },
            ));
        }
        None
    }
    pub(super) fn deadlines<const P: usize>(
        &self,
        book: &Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Deadlines {
        let mut deadlines = Deadlines {
            canonical: None,
            native: None,
            now,
        };
        if let Some(at) = book.next_maintenance() {
            deadlines.add_canonical(at);
        }
        self.ctns.wait_deadlines(&mut deadlines);
        for (index, tunnel) in self.tunnels.iter().enumerate() {
            let Some(owner) = tunnel.owner.as_ref().filter(|_| !tunnel.closing) else {
                continue;
            };
            if let Some(at) = owner.next_deadline() {
                deadlines.add_canonical(at);
            }
            if self.ctns.endpoint_count(index) == 0
                && let Some(at) = tunnel.idle_deadline(self.limits.idle_micros)
            {
                deadlines.add_canonical(at);
            }
            if let Some(at) = owner.keepalive_deadline(book) {
                deadlines.add_canonical(at);
            }
            self.repair_deadlines(index, book, &mut deadlines);
        }
        for slot in self.channel_slots.occupied_from(0) {
            let c = &self.channels[slot];
            if !c.closing
                && let Some(Endpoint::Opening { expires, hard, .. }) = c.endpoint
            {
                deadlines.add_canonical(expires);
                deadlines.add_native(hard);
            }
            if let Some(at) = c.owner.as_ref().and_then(ChannelOwner::next_wakeup) {
                deadlines.add_canonical(at);
            }
        }
        deadlines
    }
    pub(super) fn maintain<const P: usize>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        // One actionable original wait precedes due route maintenance
        // or authenticated input. Admission into this table happens only below,
        // so at most its fixed occupancy can delay those other classes.
        if self.service_loose(now)? {
            return Ok(true);
        }
        if book.next_maintenance().is_some_and(|at| at <= now) {
            book.tick(now)?;
            return Ok(true);
        }
        if let Some(route) = book.releasable_route() {
            book.release_route(route)?;
            return Ok(true);
        }
        for slot in 0..self.pending.len() {
            if let Some(p) = self.pending[slot]
                && !p.started
            {
                let cancel = match p.effect {
                    Effect::Control { tunnel, queued } => self.tunnels[tunnel]
                        .owner
                        .as_ref()
                        .is_none_or(|o| !o.queued_needed(queued)),
                    Effect::Channel { slot, .. } => self.closing || self.channels[slot].lost,
                    Effect::Rejection { number, .. } => {
                        self.closing || self.tunnels[number.tunnel].closing
                    }
                };
                if cancel {
                    match book.cancel_frame(p.effect.frame()) {
                        Ok(()) => return Ok(true),
                        Err(ProtocolError::WouldBlock) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        if self.consume_held(book, now)? {
            return Ok(true);
        }
        for offset in 0..4 {
            let class = (self.class + offset) % 4;
            let worked = match class {
                0 => self.application(now)?,
                1 => self.outgoing(book, now)?,
                2 => self.maintain_channels(book, now)?,
                _ => {
                    let mut worked = false;
                    for i in 0..self.tunnels.len() {
                        let Some(owner) = self.tunnels[i].owner.as_ref() else {
                            continue;
                        };
                        let scope = owner.scope();
                        let snapshot = owner.snapshot();
                        let no_dh = owner.pending_identity_dh().is_none();
                        let no_channels = self.ctns.endpoint_count(i) == 0;
                        if !self.tunnels[i].closing
                            && no_channels
                            && self.tunnels[i]
                                .idle_deadline(self.limits.idle_micros)
                                .is_some_and(|at| now >= at)
                        {
                            self.tunnels[i]
                                .owner
                                .as_mut()
                                .ok_or(ProtocolError::NotReady)?
                                .close(scope)?;
                            self.tunnels[i].closing = true;
                            worked = true;
                            break;
                        }
                        if self.tunnels[i].closing {
                            let peer =
                                self.tunnels[i].peer.ok_or(ProtocolError::StaleGeneration)?;
                            if book.close_peer(peer)? != 0 {
                                worked = true;
                                break;
                            }
                            if let Some(route) = self.tunnels[i].route.take() {
                                match book.close_route(route) {
                                    Ok(())
                                    | Err(ProtocolError::Closed | ProtocolError::StaleGeneration) =>
                                        {}
                                    Err(e) => return Err(e),
                                }
                                worked = true;
                                break;
                            }
                            if no_channels
                                && !book.peer_has_work(peer)
                                && !self.pending.iter().flatten().any(|p| match p.effect {
                                    Effect::Control { tunnel, .. } => tunnel == i,
                                    Effect::Rejection { number, .. } => number.tunnel == i,
                                    Effect::Channel { .. } => false,
                                })
                                && snapshot.pending.is_none()
                                && no_dh
                            {
                                let owner = self.tunnels[i]
                                    .owner
                                    .take()
                                    .ok_or(ProtocolError::NotReady)?;
                                self.tunnels[i].free =
                                    Some(owner.into_stores().map_err(|r| r.reason)?);
                                self.tunnels[i].peer = None;
                                self.tunnels[i].numbers = None;
                                self.tunnels[i].repair = None;
                                worked = true;
                                break;
                            }
                            continue;
                        }
                        let event = self.tunnels[i]
                            .owner
                            .as_mut()
                            .ok_or(ProtocolError::NotReady)?
                            .tick(scope, now)?;
                        if self.tunnels[i].reset.pending() || self.ctns.channel_count(i) != 0 {
                            self.drive_initial(i, now)?;
                            let _ready = self.ensure_route(i, book, now)?;
                        }
                        if self.drive_repair(i, book, now)? {
                            worked = true;
                            break;
                        }
                        if self.output_control(i, book, now)? {
                            worked = true;
                            break;
                        }
                        if let Some(route) = book.keepalive_due_for(scope.peer(), now) {
                            match self.tunnels[i]
                                .owner
                                .as_mut()
                                .ok_or(ProtocolError::NotReady)?
                                .keepalive(scope, route, book, now)
                            {
                                Ok(()) => {
                                    worked = true;
                                    break;
                                }
                                Err(ProtocolError::NotReady) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if !matches!(event, controller::Event::Idle) {
                            worked = true;
                            break;
                        }
                    }
                    worked
                }
            };
            if worked {
                self.class = (class + 1) % 4;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn maintain_channels<const P: usize>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) -> Result<bool, ProtocolError> {
        let capacity = self.channels.len();
        for range in [self.cursor..capacity, 0..self.cursor] {
            if range.is_empty() {
                continue;
            }
            let mut sweep = self.channel_slots.sweep_from(range.start);
            while let Some(slot) = sweep
                .next(&self.channel_slots)
                .filter(|&slot| slot < range.end)
            {
                if self.service_channel(slot, now)? || self.output_channel(slot, book, now)? {
                    let next = slot + 1;
                    self.cursor = if next == capacity { 0 } else { next };
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

impl<
    'node,
    'book,
    'server,
    'app,
    'appstore,
    'appbytes,
    'store,
    'bytes,
    'core,
    E: Entropy,
    const P: usize,
> bridge::Observer<'core, 'book, P>
    for State<'node, 'book, 'server, 'app, 'appstore, 'appbytes, 'store, 'bytes, E>
{
    fn neighbor(
        &mut self,
        source: bridge::Source<'core, 'book>,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) {
        // The actual Book already owns this original neighbor proof; no raw PID
        // reminting is needed. Existing demand will use only current_neighbor.
        if book.current_neighbor(source.peer().identity().0) != Some(source.neighbor()) {
            self.fault(ProtocolError::StaleGeneration);
            return;
        }
        if let Some(index) = self.tunnel_index(source.peer().identity().0) {
            self.tunnels[index].used = now;
        }
    }
    fn retired(
        &mut self,
        source: bridge::Source<'core, 'book>,
        _routes: usize,
        _book: &mut Book<'book, '_, '_, P>,
        _now: MonoInstant,
    ) {
        if let Some(index) = self.tunnel_index(source.peer().identity().0) {
            self.tunnels[index].route = None;
        }
        // Working keys and Numbers survive path loss; original sends were
        // settled by Bridge callbacks before this retirement notification.
    }
    fn input<'message>(
        &mut self,
        _source: bridge::Source<'core, 'book>,
        event: connection::Event<'book, 'message>,
        wire: &'message [u8],
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) {
        let mut subject = _source.peer().identity().0;
        let result = (|| -> Result<(), ProtocolError> {
            match event {
                connection::Event::Created { route, reset }
                | connection::Event::Duplicate { route, reset } => {
                    if let Some(peer) = book.route_info(route)?.expected_peer {
                        subject = peer;
                        let i = self.ensure_tunnel(peer, book, now)?;
                        if let Reset::Fresh(proof) = reset {
                            let owner = self.tunnels[i]
                                .owner
                                .as_mut()
                                .ok_or(ProtocolError::NotReady)?;
                            owner.peer_reset(owner.scope(), proof, now)?;
                        }
                        self.drive_initial(i, now)?;
                    }
                }
                connection::Event::Ready(route) => {
                    if let Some(peer) = book.route_info(route)?.expected_peer {
                        subject = peer;
                        let i = self.ensure_tunnel(peer, book, now)?;
                        self.drive_initial(i, now)?;
                    }
                }
                connection::Event::Endpoint(input) => {
                    let peer = input.expected_peer();
                    subject = peer;
                    let index = self.ensure_tunnel(peer, book, now)?;
                    let owner = self.tunnels[index]
                        .owner
                        .as_mut()
                        .ok_or(ProtocolError::NotReady)?;
                    owner.tick(owner.scope(), now)?;
                    match input.message() {
                        PeerMessage::KeyExchange { .. } | PeerMessage::KeyExchangeAuth { .. } => {
                            let event =
                                owner.control(owner.scope(), input, now, &mut self.entropy)?;
                            self.control_event(index, event)?;
                        }
                        PeerMessage::Encrypted { .. } => {
                            if self.held.is_some() {
                                self.fail(peer, None, ProtocolError::Capacity);
                                return Ok(());
                            }
                            let received =
                                owner.open(owner.scope(), input, wire, self.plaintext)?;
                            let length = received.opened.bytes().len();
                            let allocation = received.opened.scope().allocation();
                            self.held = Some(Held {
                                tunnel: index,
                                allocation,
                                route: input.route(),
                                length,
                            });
                            self.report.authenticated = self.report.authenticated.saturating_add(1);
                        }
                        _ => return Err(ProtocolError::Unsupported),
                    }
                }
                connection::Event::Retired(_)
                | connection::Event::Forwarded { .. }
                | connection::Event::Rejected { .. }
                | connection::Event::Ignored => {}
            }
            Ok(())
        })();
        if let Err(reason) = result {
            match reason {
                ProtocolError::Authentication
                | ProtocolError::Replay
                | ProtocolError::Malformed
                | ProtocolError::Capacity
                | ProtocolError::WouldBlock
                | ProtocolError::TooLarge
                | ProtocolError::NotReady => self.fail(subject, None, reason),
                other => self.fault(other),
            }
        }
    }
    fn started(
        &mut self,
        binding: bridge::Binding<'core, 'book>,
        book: &mut Book<'book, '_, '_, P>,
        _now: MonoInstant,
    ) {
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.is_some_and(|p| p.effect.frame() == binding.frame()))
        else {
            return;
        };
        let Some(mut pending) = self.pending[index] else {
            return;
        };
        let result = match pending.effect {
            Effect::Control { tunnel, queued } => self.tunnels[tunnel]
                .owner
                .as_mut()
                .ok_or(ProtocolError::StaleGeneration)
                .and_then(|o| o.bind_queued(queued, book, binding.attempt())),
            _ => Ok(()),
        };
        pending.started = true;
        self.pending[index] = Some(pending);
        if let Err(e) = result {
            self.fault(e)
        }
    }
    fn exposed(
        &mut self,
        binding: bridge::Binding<'core, 'book>,
        _state: gnunet_core_client_host::PayloadState<'core>,
        _book: &mut Book<'book, '_, '_, P>,
        _now: MonoInstant,
    ) {
        if let Some(effect) = self
            .pending
            .iter()
            .flatten()
            .find(|p| p.effect.frame() == binding.frame())
            .map(|p| p.effect)
            && let Effect::Channel { slot, attempt, .. } = effect
        {
            let result = self.channels[slot]
                .owner
                .as_mut()
                .ok_or(ProtocolError::StaleGeneration)
                .and_then(|o| o.exposed(attempt));
            if let Err(e) = result {
                self.fault(e)
            }
        }
    }
    fn completed(
        &mut self,
        completion: connection::Completion<'book>,
        _binding: Option<bridge::Binding<'core, 'book>>,
        _state: Option<gnunet_core_client_host::PayloadState<'core>>,
        book: &mut Book<'book, '_, '_, P>,
        now: MonoInstant,
    ) {
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.is_some_and(|p| p.effect.frame() == completion.frame))
        else {
            return;
        };
        let Some(pending) = self.pending[index] else {
            return;
        };
        let result = match pending.effect {
            Effect::Control { tunnel, queued } => self.tunnels[tunnel]
                .owner
                .as_mut()
                .ok_or(ProtocolError::StaleGeneration)
                .and_then(|o| o.complete_queued(queued, book, completion, now).map(|_| ())),
            Effect::Channel {
                slot,
                attempt,
                route,
                ..
            } => self.channels[slot]
                .owner
                .as_mut()
                .ok_or(ProtocolError::StaleGeneration)
                .and_then(|o| {
                    if completion.route != Some(route) {
                        return Err(ProtocolError::StaleGeneration);
                    }
                    let emission = if completion.outcome == Outcome::Written {
                        peer::Emission::Sent {
                            connection: route.connection(),
                        }
                    } else {
                        peer::Emission::Failed
                    };
                    o.settle(attempt, emission, now).map(|_| ())
                }),
            Effect::Rejection { number, .. } => self.ctns.finish_rejection(number),
        };
        if let Err(e) = result {
            self.fault(e)
        } else {
            self.pending[index] = None;
        }
    }
}
