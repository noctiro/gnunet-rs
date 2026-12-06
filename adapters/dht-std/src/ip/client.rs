use super::receive::ReceivePool;
use super::*;
use gnunet_service_runtime::network::{
    BindAttemptError, IpBindPlan, IpBindings, IpFamilies, SocketPolicy,
    listener_socket::{self, BindAddress as NativeBindAddress, BindError, BoundEndpoint},
};
use gnunet_service_runtime::network_change::NetworkChanges;
use gnunet_wire::official::{Frame, HEADER_LEN};
use send::SendQueue;
use std::{
    future::Future,
    net::UdpSocket as StdSocket,
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use targets::Targets;
use tokio::{
    net::UdpSocket,
    time::{Sleep, sleep_until},
};
mod send;
mod targets;
#[cfg(test)]
mod tests;

const SCAN_INTERVAL: Duration = Duration::from_secs(60);
struct Binding {
    socket: UdpSocket,
    local: BoundEndpoint,
}
/// Caller-polled bounded direct-IP owner. Construction and polling require a
/// Tokio IO/time context; no worker, detached task or retransmission is started.
pub struct Client<'id> {
    instance: &'id Instance,
    config: Config,
    receive_pool: Rc<ReceivePool>,
    identity: Option<[u8; 32]>,
    changing: bool,
    sockets: Vec<Binding>,
    bound: Vec<SocketAddr>,
    targets: Targets<'id>,
    sends: SendQueue<'id>,
    addresses: addresses::Snapshot,
    address_revision: u64,
    addresses_current: bool,
    address_changed: bool,
    network_changes: NetworkChanges,
    refresh: Pin<Box<Sleep>>,
    next_read: usize,
    send_first: bool,
    packet: Option<Packet<'id>>,
    closing: bool,
    closed: bool,
}
fn vector<T>(count: usize) -> Result<Vec<T>, Error> {
    let mut value = Vec::new();
    value
        .try_reserve_exact(count)
        .map_err(|_| Fault::Capacity)?;
    Ok(value)
}
fn socket_buffers(socket: &StdSocket) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    let requested = 2 * MAX_DATAGRAM_BYTES;
    socket.set_send_buffer_size(requested)?;
    socket.set_recv_buffer_size(requested)?;
    if socket.send_buffer_size()? < MAX_DATAGRAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DHT IP send buffer cannot hold a maximum datagram",
        ));
    }
    if socket.recv_buffer_size()? < MAX_DATAGRAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DHT IP receive buffer cannot hold a maximum datagram",
        ));
    }
    Ok(())
}
fn isolated_receive_error(error: &io::Error) -> bool {
    gnunet_native::network::isolated_datagram_receive_error(error)
}

fn bind(address: NativeBindAddress, socket_policy: &SocketPolicy) -> Result<Binding, BindError> {
    let (socket, local) = listener_socket::udp(address, socket_policy)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket;
        gnunet_native::network::suppress_udp_connection_resets(socket.as_socket())
            .map_err(BindError::Native)?;
    }
    socket_buffers(&socket).map_err(BindError::Native)?;
    let socket = UdpSocket::from_std(socket).map_err(BindError::Native)?;
    Ok(Binding { socket, local })
}

impl<'id> Client<'id> {
    /// Bind the actual configured numeric sockets and snapshot real interfaces.
    /// No CORE, resolver, NSE service or private key is opened by this owner.
    pub fn new(instance: &'id mut Instance, config: Config) -> Result<Self, Error> {
        Self::new_with_socket_policy(instance, config, &SocketPolicy::default())
    }

    /// Bind actual DHTU-IP sockets after preparing each native socket in the
    /// application's egress policy. A refused socket is never used for IO.
    pub fn new_with_socket_policy(
        instance: &'id mut Instance,
        config: Config,
        socket_policy: &SocketPolicy,
    ) -> Result<Self, Error> {
        Self::with_network_changes(instance, config, socket_policy, NetworkChanges::default())
    }

    pub(crate) fn with_network_changes(
        instance: &'id mut Instance,
        config: Config,
        socket_policy: &SocketPolicy,
        network_changes: NetworkChanges,
    ) -> Result<Self, Error> {
        let packets = NonZeroUsize::new(config.packets)
            .filter(|count| count.get() <= 1024)
            .ok_or(Fault::InvalidInput)?;
        if config.targets == 0
            || config.targets > 65_536
            || config.sends == 0
            || config.sends > 65_536
            || config.send_bytes < DATAGRAM_PREFIX_LEN + HEADER_LEN
            || config.interfaces.addresses > 65_536
        {
            return Err(Fault::InvalidInput.into());
        }
        let targets = Targets::new(config.targets)?;
        let sends = SendQueue::new(config.sends, config.send_bytes)?;
        let mut sockets = vector(2)?;
        if let Some(address) = config.bind {
            sockets.push(
                bind(address.with_port(config.port), socket_policy).map_err(io::Error::from)?,
            );
        } else {
            let mut port = config.port;
            IpBindPlan::Available(IpBindings::wildcard(port, IpFamilies::Both)).try_bind(
                |mut address| {
                    address.set_port(port);
                    let address =
                        NativeBindAddress::new(address).map_err(BindAttemptError::Failed)?;
                    let binding = bind(address, socket_policy).map_err(BindAttemptError::from)?;
                    // The first successful family chooses a shared ephemeral port.
                    port = binding.local.address().port();
                    sockets.push(binding);
                    Ok(())
                },
                |_, _| {},
            )?;
        }
        let mut bound = vector(sockets.len())?;
        bound.extend(sockets.iter().map(|socket| socket.local.address()));
        let addresses = addresses::snapshot(config, &bound)?;
        let refresh = Box::pin(sleep_until(Instant::now() + SCAN_INTERVAL));
        Ok(Self {
            instance,
            config,
            receive_pool: Rc::new(ReceivePool::new(packets)),
            identity: None,
            changing: false,
            sockets,
            bound,
            targets,
            sends,
            addresses,
            address_revision: 1,
            addresses_current: true,
            address_changed: true,
            network_changes,
            refresh,
            next_read: 0,
            send_first: true,
            packet: None,
            closing: false,
            closed: false,
        })
    }
    /// Apply an actual PILS identity. Changing it first retires every old
    /// endpoint/send; new admission waits until those original facts drain.
    pub fn set_identity(&mut self, identity: [u8; 32]) -> Result<(), Error> {
        if self.closing {
            return Err(Fault::Closed.into());
        }
        if self.identity != Some(identity) {
            self.targets
                .retire_where(DisconnectReason::IdentityChanged, |_| true);
            self.changing = !self.targets.is_empty();
            self.packet = None;
            self.identity = Some(identity);
            self.wake();
        }
        Ok(())
    }
    /// Current applied actual PILS identity, independently of old retirement debt.
    #[must_use]
    pub const fn identity(&self) -> Option<[u8; 32]> {
        self.identity
    }
    /// Actual socket binding products, including an actual ephemeral port.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.bound
    }
    /// Maximum frame carried by at least one actually bound family. A single
    /// available IPv4 socket never advertises the larger IPv6 admission bound;
    /// no live sockets (after close) returns zero.
    #[must_use]
    pub fn frame_limit(&self) -> usize {
        self.sockets
            .iter()
            .map(|socket| datagram_limit(socket.local.address()) - DATAGRAM_PREFIX_LEN)
            .max()
            .unwrap_or(0)
    }
    /// Last complete actual interface/binding snapshot.
    #[must_use]
    pub fn addresses(&self) -> &[Address] {
        self.addresses.addresses()
    }
    /// Unique scope-free URLs for the current public HELLO candidate set.
    pub(crate) fn address_urls(&self) -> impl Iterator<Item = &[u8]> + Clone {
        addresses::wire_urls(self.addresses())
    }
    /// Monotonic address bytes/validity revision. Losing snapshot validity also
    /// fences a not-yet-published address signature's original context.
    #[must_use]
    pub const fn address_revision(&self) -> u64 {
        self.address_revision
    }
    /// Whether the retained addresses came from the latest complete successful
    /// snapshot. Failure retains historical bytes, which cannot justify a new
    /// signed expiration until an actual complete refresh succeeds.
    #[must_use]
    pub const fn addresses_current(&self) -> bool {
        self.addresses_current
    }
    fn current_addresses(&self) -> Option<&addresses::Snapshot> {
        self.addresses_current.then_some(&self.addresses)
    }
    /// Original configured IP network-size estimate, without a subscription.
    #[must_use]
    pub const fn network_size(&self) -> u64 {
        self.config.network_size
    }
    fn wake(&self) {
        self.receive_pool.wake();
    }
    fn live(&self) -> Result<(), Error> {
        if self.closing {
            Err(Fault::Closed.into())
        } else if self.identity.is_none() || self.changing {
            Err(Fault::NotReady.into())
        } else {
            Ok(())
        }
    }
    pub(crate) fn route_retired(&self, peer: Peer<'id>) -> bool {
        peer.endpoint.link_scope().is_some()
            && self
                .targets
                .find_generation(peer)
                .map_or(true, |index| self.targets.get(index).retirement().is_some())
    }
    fn retire(&mut self, index: usize, reason: DisconnectReason) {
        let peer = self.targets.get(index).peer;
        self.targets.retire(index, reason);
        if self
            .packet
            .as_ref()
            .is_some_and(|packet| packet.peer == peer)
        {
            self.packet = None;
        }
        self.wake();
    }
    fn admit(&mut self, identity: [u8; 32], endpoint: PeerEndpoint) -> Result<usize, Error> {
        self.live()?;
        endpoint.check_link(self.current_addresses())?;
        if Some(identity) == self.identity {
            return Err(Fault::InvalidInput.into());
        }
        if !self
            .sockets
            .iter()
            .any(|socket| socket.local.address().is_ipv4() == endpoint.socket_addr().is_ipv4())
        {
            return Err(Fault::Unsupported.into());
        }
        if let Ok(index) = self.targets.locate(endpoint) {
            let target = self.targets.get_mut(index);
            if target.retirement().is_some() {
                return Err(Fault::WouldBlock.into());
            }
            if target.peer.identity.0 != identity {
                self.retire(index, DisconnectReason::ClaimChanged);
                return Err(Fault::WouldBlock.into());
            }
            target.touched = self.instance.next()?;
            return Ok(index);
        }
        if endpoint.link_scope().is_some()
            && self
                .targets
                .iter()
                .any(|target| target.retirement() == Some(DisconnectReason::LinkChanged))
        {
            return Err(Fault::WouldBlock.into());
        }
        if self.targets.is_full() {
            if self.targets.has_retirement() {
                return Err(Fault::WouldBlock.into());
            }
            if let Some(index) = self.targets.eviction_candidate() {
                self.retire(index, DisconnectReason::Evicted);
            }
            return Err(Fault::WouldBlock.into());
        }
        let index = self
            .targets
            .insert(self.instance, PeerIdentity(identity), endpoint)?;
        self.wake();
        Ok(index)
    }
    /// Admit one numeric official address hint. This is not a completed remote
    /// handshake. WouldBlock can request an old target's retirement; retry only
    /// the caller's still-current original hint after its terminal facts drain.
    pub fn try_connect(&mut self, identity: [u8; 32], url: &[u8]) -> Result<Peer<'id>, Error> {
        self.live()?;
        let port = if self.config.port == 0 {
            self.bound.first().ok_or(Fault::Closed)?.port()
        } else {
            self.config.port
        };
        let hint = addresses::hint(url, port)?;
        let endpoint = match hint.route(None) {
            Err(Fault::Unsupported) => {
                let current = self.current_addresses().ok_or(Fault::NotReady)?;
                let bound_scope = self
                    .sockets
                    .iter()
                    .find_map(|socket| current.advertised_scope(socket.local.address()));
                if let Some(scope) = bound_scope {
                    hint.route(Some(scope))?
                } else {
                    // A generic HELLO does not select a local link. The hint
                    // can only refer to a unique live endpoint we already own.
                    let mut known = self.targets.iter().filter(|target| {
                        target.retirement().is_none()
                            && target.peer.identity().0 == identity
                            && hint.matches(target.peer.endpoint)
                    });
                    let original = known.next().ok_or(Fault::Unsupported)?;
                    if known.next().is_some() {
                        return Err(Fault::Unsupported.into());
                    }
                    original.peer.endpoint
                }
            }
            result => result?,
        };
        let index = self.admit(identity, endpoint)?;
        Ok(self.targets.get(index).peer)
    }
    /// Retain/drop preference on the original generation. A generation awaiting
    /// its disconnect notification is unaffected by further preference changes.
    pub fn set_preference(&mut self, peer: Peer<'id>, preferred: bool) -> Result<(), Error> {
        let index = self.targets.find_generation(peer)?;
        let target = self.targets.get_mut(index);
        if target.retirement().is_none() {
            target.preferred = preferred;
        }
        Ok(())
    }
    /// Return an original packet credit. A foreign packet can never replenish
    /// this owner's receive pool.
    pub fn release(&mut self, packet: Packet<'id>) -> Result<(), Error> {
        if !packet.lease.belongs_to(&self.receive_pool) {
            return Err(Fault::StaleGeneration.into());
        }
        drop(packet);
        Ok(())
    }
    /// Close actual sockets immediately, without sampling a clock. Poll until
    /// every original send/endpoint fate and the final Closed fact are returned.
    pub fn close(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.network_changes = NetworkChanges::default();
        self.sockets.clear();
        self.receive_pool.stop();
        self.packet = None;
        self.addresses = addresses::Snapshot::default();
        self.addresses_current = false;
        self.targets
            .retire_where(DisconnectReason::Closed, |_| true);
        self.wake();
    }
    fn receive(&mut self, cx: &mut Context<'_>) -> Result<Option<Event<'id>>, Error> {
        if !self.receive_pool.ready() {
            return Ok(None);
        }
        for offset in 0..self.sockets.len() {
            let index = (self.next_read + offset) % self.sockets.len();
            let socket = &self.sockets[index].socket;
            loop {
                match socket.poll_recv_ready(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Err(error)) => return self.recv_error(index, error),
                    Poll::Ready(Ok(())) => {}
                }
                let mut lease = self.receive_pool.lease()?;
                match socket.try_recv_from(lease.buffer()) {
                    Ok((length, endpoint)) => {
                        return self.recv_result(index, lease, length, endpoint);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return self.recv_error(index, error),
                }
            }
        }
        Ok(None)
    }
    fn recv_error(&mut self, index: usize, error: io::Error) -> Result<Option<Event<'id>>, Error> {
        // A native receive error consumes its family's turn just as a packet does.
        self.next_read = (index + 1) % self.sockets.len();
        if isolated_receive_error(&error) {
            Ok(Some(Event::ReceiveError {
                local: self.sockets[index].local.address(),
                error,
            }))
        } else {
            Err(error.into())
        }
    }
    fn recv_result(
        &mut self,
        index: usize,
        lease: ReceiveLease,
        length: usize,
        endpoint: SocketAddr,
    ) -> Result<Option<Event<'id>>, Error> {
        self.next_read = (index + 1) % self.sockets.len();
        let endpoint = match PeerEndpoint::received(endpoint) {
            Ok(endpoint) => endpoint,
            Err(reason) => return Ok(Some(Event::Discarded { endpoint, reason })),
        };
        let bytes = lease.bytes();
        let parsed = (|| -> Result<[u8; 32], Error> {
            if length > datagram_limit(endpoint.socket_addr()) || length > bytes.len() {
                return Err(Fault::TooLarge.into());
            }
            if length < DATAGRAM_PREFIX_LEN + HEADER_LEN {
                return Err(Fault::Truncated.into());
            }
            Frame::decode(&bytes[DATAGRAM_PREFIX_LEN..length])?;
            bytes[..DATAGRAM_PREFIX_LEN]
                .try_into()
                .map_err(|_| Fault::Truncated.into())
        })();
        match parsed.and_then(|identity| self.admit(identity, endpoint)) {
            Ok(index) => {
                let peer = self.targets.get(index).peer;
                self.packet = Some(Packet {
                    peer,
                    lease,
                    length,
                });
                if self.targets.announce(index) {
                    return Ok(Some(Event::Connected(peer)));
                }
                Ok(self.packet.take().map(Event::Message))
            }
            Err(error) => {
                let Error::Protocol(reason) = error else {
                    return Err(error);
                };
                Ok(Some(Event::Discarded {
                    endpoint: endpoint.socket_addr(),
                    reason,
                }))
            }
        }
    }
    #[cfg(test)]
    pub(super) fn inject_receive_error(
        &mut self,
        error: io::Error,
    ) -> Result<Option<Event<'id>>, Error> {
        self.recv_error(self.next_read, error)
    }

    #[cfg(test)]
    pub(super) fn queue_capacities(&self) -> (usize, usize) {
        (self.targets.capacity(), self.sends.capacity())
    }

    fn retire_link_targets(&mut self) {
        self.targets
            .retire_where(DisconnectReason::LinkChanged, |endpoint| {
                endpoint.link_scope().is_some()
            });
        if self
            .packet
            .as_ref()
            .is_some_and(|packet| packet.peer.endpoint.link_scope().is_some())
        {
            self.packet = None;
        }
    }

    pub(crate) fn poll_refresh(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<Event<'id>>, Error> {
        self.poll_refresh_with(cx, addresses::snapshot)
    }

    fn poll_refresh_with(
        &mut self,
        cx: &mut Context<'_>,
        snapshot: impl FnOnce(Config, &[SocketAddr]) -> io::Result<addresses::Snapshot>,
    ) -> Result<Option<Event<'id>>, Error> {
        if self.closing {
            return Ok(None);
        }
        let hinted = self.network_changes.poll_changed(cx).is_ready();
        let elapsed = self.refresh.as_mut().poll(cx).is_ready();
        if !hinted && !elapsed {
            return Ok(None);
        }
        self.refresh.as_mut().reset(Instant::now() + SCAN_INTERVAL);
        // A successful unchanged scan can suspend without another driver turn.
        let _next_scan = self.refresh.as_mut().poll(cx);
        if hinted {
            // Register the next single-consumer wait even when the scan is unchanged.
            cx.waker().wake_by_ref();
        }
        match snapshot(self.config, &self.bound) {
            Ok(addresses) if addresses != self.addresses || !self.addresses_current => {
                let revision = self
                    .address_revision
                    .checked_add(1)
                    .ok_or(Fault::Overflow)?;
                if !addresses::same_links(self.addresses(), addresses.addresses()) {
                    self.retire_link_targets();
                }
                self.addresses = addresses;
                self.address_revision = revision;
                self.addresses_current = true;
                self.address_changed = true;
            }
            Ok(_) => {}
            Err(error) => {
                if self.addresses_current {
                    self.address_revision = self
                        .address_revision
                        .checked_add(1)
                        .ok_or(Fault::Overflow)?;
                    self.addresses_current = false;
                    self.retire_link_targets();
                }
                self.address_changed = false;
                return Ok(Some(Event::AddressRefreshFailed(error)));
            }
        }
        Ok(None)
    }

    /// Drive original address refresh, socket and deadline wakes. Each call
    /// performs at most one terminal send or one received datagram.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event<'id>, Error>> {
        if let Some(event) = self.poll_refresh(cx)? {
            return Poll::Ready(Ok(event));
        }
        self.poll_io(cx)
    }

    pub(crate) fn poll_io(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event<'id>, Error>> {
        if self.closed {
            return Poll::Pending;
        }
        self.receive_pool.register(cx.waker());
        if let Some(peer) = self.targets.announce_next() {
            return Poll::Ready(Ok(Event::Connected(peer)));
        }
        // Terminal debt precedes receive work, including during source change
        // and close. Normal socket writes and reads alternate below.
        if let Some(event) = self.guard_sends(cx)? {
            return Poll::Ready(Ok(event));
        }
        // The guard returned any send still owed by a retiring target above.
        if let Some((peer, reason)) = self.targets.pop_retired() {
            if self.targets.is_empty() {
                self.changing = false;
            }
            return Poll::Ready(Ok(Event::Disconnected { peer, reason }));
        }
        if self.targets.is_empty() {
            self.changing = false;
        }
        if self.closing {
            self.closed = true;
            self.receive_pool.forget_waker();
            return Poll::Ready(Ok(Event::Closed));
        }
        if let Some(packet) = self.packet.take() {
            return Poll::Ready(Ok(Event::Message(packet)));
        }
        if self.address_changed {
            self.address_changed = false;
            return Poll::Ready(Ok(Event::AddressesChanged {
                revision: self.address_revision,
            }));
        }
        if self.identity.is_none() || self.changing {
            return Poll::Pending;
        }
        for write in [self.send_first, !self.send_first] {
            let event = if write {
                self.write_send(cx)?
            } else {
                self.receive(cx)?
            };
            if let Some(event) = event {
                self.send_first = !write;
                return Poll::Ready(Ok(event));
            }
        }
        Poll::Pending
    }
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.receive_pool.stop();
        self.receive_pool.forget_waker();
    }
}
