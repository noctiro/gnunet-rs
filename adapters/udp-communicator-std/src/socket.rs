//! One owned native UDP socket with retained atomic TX and explicit RX consumption.
//! Waiting futures borrow this owner; cancellation cannot recreate or drop its packet.
use gnunet_service_runtime::network::{
    DatagramRead, DatagramReceiveError, DatagramScratch, IpFamily, ReceivedDatagram,
    SocketOpenError, SocketPolicy,
    listener_socket::{self, BindAddress},
};
use gnunet_types::{Error, Rejected};
use gnunet_udp_communicator_core::send::{Datagram, DatagramBuffer, DatagramLayout};
use socket2::SockRef;
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::net::UdpSocket;
#[cfg(feature = "transport")]
mod discovery;
mod route;
#[cfg(feature = "transport")]
pub(crate) use route::PeerTarget;
#[cfg(all(test, feature = "transport"))]
mod tests;
const MAX_DATAGRAM: usize = u16::MAX as usize;
// A receipt outlives a mutable borrow and can survive an owner's Drop. A checked,
// never-reused process identity prevents collision after a socket move or rebind.
static NEXT_SOCKET: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketId(u64);
impl SocketId {
    fn next() -> Result<Self, Error> {
        NEXT_SOCKET
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(Self)
            .map_err(|_| Error::Overflow)
    }
}

pub(crate) const fn layout_for(family: IpFamily) -> DatagramLayout {
    match family {
        IpFamily::V4 => DatagramLayout::IPV4,
        IpFamily::V6 => DatagramLayout::IPV6,
    }
}

/// Native operation failure; actual OS errors retain their original cause.
#[derive(Debug)]
pub enum SocketError {
    /// Explicit resource/framing/lifecycle rejection.
    Core(Error),
    /// Original native socket failure.
    Io(io::Error),
    /// The OS could not create a socket in this address family.
    FamilyUnavailable(io::Error),
    /// Application refused preparation before the descriptor was bound.
    Protection(io::Error),
}
impl std::fmt::Display for SocketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "UDP socket: {e}"),
            Self::Io(e) => write!(f, "UDP socket: {e}"),
            Self::FamilyUnavailable(e) => write!(f, "UDP socket family unavailable: {e}"),
            Self::Protection(e) => write!(f, "UDP socket protection: {e}"),
        }
    }
}
impl std::error::Error for SocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(_) => None,
            Self::Io(e) | Self::FamilyUnavailable(e) | Self::Protection(e) => Some(e),
        }
    }
}
impl From<Error> for SocketError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}
impl From<io::Error> for SocketError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
struct Pending {
    target: SocketAddr,
    packet: Datagram,
    #[cfg(feature = "transport")]
    completion: Option<gnunet_resources::PackedSlot>,
}

enum SendSlot {
    Idle(DatagramBuffer),
    Queued(Pending),
}

impl Default for SendSlot {
    fn default() -> Self {
        Self::Idle(DatagramBuffer::default())
    }
}

impl SendSlot {
    fn pending(&self) -> Option<&Pending> {
        match self {
            Self::Idle(_) => None,
            Self::Queued(pending) => Some(pending),
        }
    }

    fn take(&mut self) -> Option<Pending> {
        match std::mem::take(self) {
            Self::Queued(pending) => Some(pending),
            idle @ Self::Idle(_) => {
                *self = idle;
                None
            }
        }
    }
}
/// Local completion of one complete atomic UDP syscall. It is not delivery or
/// incoming flow-control authority and never replenishes cryptographic ACK credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sent {
    /// Original operation of the retained immutable packet.
    pub operation: u64,
    /// Actual native target used by this operation.
    pub target: SocketAddr,
    /// Complete bytes transferred by the single syscall.
    pub bytes: usize,
}
/// Receipt for one retained original datagram. Copies are diagnostics; the owner
/// checks the private original socket identity and generation before access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    owner: SocketId,
    generation: u64,
    address: SocketAddr,
    bytes: usize,
}
impl Receipt {
    #[cfg(all(test, feature = "transport"))]
    pub(crate) const fn with_fixture_source(mut self, source: SocketAddr) -> Self {
        self.address = source;
        self
    }

    /// Actual source address returned by the original receive syscall.
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.address
    }
    /// Actual datagram payload extent; no native struct size is inferred.
    #[must_use]
    pub const fn len(self) -> usize {
        self.bytes
    }
    /// Whether the original datagram had a zero-length payload.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.bytes == 0
    }
}
struct BoundSocket {
    io: Arc<UdpSocket>,
    receive: DatagramScratch,
    #[cfg(feature = "transport")]
    broadcast_enabled: bool,
}

struct PendingReceive {
    packet: ReceivedDatagram<'static>,
    #[cfg(feature = "transport")]
    parked: bool,
}

/// Sole socket/TX/RX reader. Bound default IPv6 sockets set IPV6_V6ONLY;
/// adopted utility scan descriptors retain their bound endpoint and IPv6 mode.
/// RX buffer requests cover a maximum datagram and kernel accounting. All IPv6
/// owners reject mapped-v4 destinations. Addresses do not assert peer identity.
pub struct DatagramSocket {
    socket_policy: SocketPolicy,
    owner: SocketId,
    socket: Option<BoundSocket>,
    local: SocketAddr,
    send_slot: SendSlot,
    #[cfg(feature = "transport")]
    discovery: Option<discovery::Pending>,
    received: Option<PendingReceive>,
    generation: u64,
}
impl DatagramSocket {
    /// Bind a real nonblocking native socket inside an active Tokio IO runtime.
    /// Receive storage is allocated only when the socket becomes readable.
    /// Windows reserves this default socket's address exclusively before bind;
    /// adopting an already-bound scan socket does not change its bind policy.
    /// The original socket policy also governs later native burst sockets.
    pub fn bind(address: SocketAddr, socket_policy: SocketPolicy) -> Result<Self, SocketError> {
        use listener_socket::BindError::{AddressInUse, Native, Open};
        let address = BindAddress::new(address)?;
        let (standard, endpoint) =
            listener_socket::udp(address, &socket_policy).map_err(|error| match error {
                Open(SocketOpenError::FamilyUnavailable(error)) => {
                    SocketError::FamilyUnavailable(error)
                }
                Open(SocketOpenError::Protection(error)) => SocketError::Protection(error),
                Open(SocketOpenError::Create(error)) | AddressInUse(error) | Native(error) => {
                    SocketError::Io(error)
                }
            })?;
        Self::install(
            UdpSocket::from_std(standard)?,
            endpoint.address(),
            socket_policy,
            DatagramScratch::zeroizing(MAX_DATAGRAM)?,
        )
    }

    /// Keep the selected scan socket and use the communicator's original
    /// receive workspace and socket policy.
    #[cfg(feature = "transport")]
    pub(crate) fn adopt_scan(socket: UdpSocket, default: &Self) -> Result<Self, SocketError> {
        let receive = default
            .socket
            .as_ref()
            .ok_or(Error::Closed)?
            .receive
            .clone();
        let local = socket.local_addr()?;
        if local.port() == 0 || !IpFamily::from(local).matches_native(local) {
            return Err(Error::InvalidInput.into());
        }
        Self::install(socket, local, default.socket_policy.clone(), receive)
    }

    fn install(
        socket: UdpSocket,
        local: SocketAddr,
        socket_policy: SocketPolicy,
        receive: DatagramScratch,
    ) -> Result<Self, SocketError> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsSocket;
            gnunet_native::network::suppress_udp_connection_resets(socket.as_socket())?;
        }

        // BSD defaults can be smaller than one maximum UDP datagram. Reserve
        // room for its payload and kernel accounting before publishing RX.
        let native = SockRef::from(&socket);
        let minimum = (MAX_DATAGRAM + 1) * 2;
        if native.recv_buffer_size()? < minimum {
            native.set_recv_buffer_size(minimum)?;
        }
        Ok(Self {
            socket_policy,
            owner: SocketId::next()?,
            socket: Some(BoundSocket {
                io: Arc::new(socket),
                receive,
                #[cfg(feature = "transport")]
                broadcast_enabled: false,
            }),
            local,
            send_slot: SendSlot::default(),
            #[cfg(feature = "transport")]
            discovery: None,
            received: None,
            generation: 0,
        })
    }

    /// Reuse idle storage for later reads. An already received datagram still
    /// owns its original lease until its exact receipt is retired.
    #[cfg(feature = "transport")]
    pub(crate) fn share_receive_with(&mut self, other: &Self) -> Result<(), Error> {
        let receive = &other.socket.as_ref().ok_or(Error::Closed)?.receive;
        self.socket.as_mut().ok_or(Error::Closed)?.receive = receive.clone();
        Ok(())
    }

    /// Sharing is only for the public burst sender. Its API never reads this
    /// default socket: this DatagramSocket remains its sole reader/dispatcher.
    #[cfg(feature = "transport")]
    pub(crate) fn shared(&self) -> Result<Arc<UdpSocket>, Error> {
        Ok(self.socket.as_ref().ok_or(Error::Closed)?.io.clone())
    }
    /// Original policy for sockets derived from this owner.
    #[must_use]
    pub const fn socket_policy(&self) -> &SocketPolicy {
        &self.socket_policy
    }
    /// Original actual local endpoint, retained for teardown diagnostics.
    #[must_use]
    pub const fn local_address(&self) -> SocketAddr {
        self.local
    }
    /// Native address family of the original socket.
    #[must_use]
    pub const fn family(&self) -> IpFamily {
        match self.local {
            SocketAddr::V4(_) => IpFamily::V4,
            SocketAddr::V6(_) => IpFamily::V6,
        }
    }

    #[cfg(all(test, feature = "transport"))]
    pub(crate) fn with_fixture_bind(mut self, local: SocketAddr) -> Self {
        self.local = local;
        self
    }

    /// Official UDP packet layout for this socket's native family.
    #[must_use]
    pub const fn layout(&self) -> DatagramLayout {
        layout_for(self.family())
    }
    /// Whether an encrypted or discovery datagram owns the native send slot.
    #[must_use]
    pub const fn has_pending_send(&self) -> bool {
        let pending = matches!(self.send_slot, SendSlot::Queued(_));
        #[cfg(feature = "transport")]
        let pending = pending || self.discovery.is_some();
        pending
    }
    /// Take the erased allocation from the last whole native send, or an empty buffer.
    ///
    /// # Errors
    /// Returns [`Error::Stale`] after close or [`Error::WouldBlock`] while a
    /// packet owns the socket's send slot.
    pub fn take_send_buffer(&mut self) -> Result<DatagramBuffer, Error> {
        if self.socket.is_none() {
            return Err(Error::Stale);
        }
        #[cfg(feature = "transport")]
        if self.discovery.is_some() {
            return Err(Error::WouldBlock);
        }
        match &mut self.send_slot {
            SendSlot::Idle(buffer) => Ok(std::mem::take(buffer)),
            SendSlot::Queued(_) => Err(Error::WouldBlock),
        }
    }
    /// Admit exactly one original immutable prepared packet. Refusal returns that
    /// same owner. There is no implicit send, payload copy or nonce regeneration.
    /// A link-local unicast target needs a zone from the target or original bind.
    pub fn queue(
        &mut self,
        target: SocketAddr,
        packet: Datagram,
    ) -> Result<(), Rejected<Datagram>> {
        let target = if self.family().matches_native(target) {
            self.resolve_link_local(target)
        } else {
            Err(Error::InvalidInput)
        };
        self.enqueue(
            target,
            packet,
            #[cfg(feature = "transport")]
            None,
        )
    }

    #[cfg(feature = "transport")]
    pub(crate) fn queue_peer(
        &mut self,
        target: PeerTarget,
        packet: Datagram,
        completion: Option<gnunet_resources::PackedSlot>,
    ) -> Result<(), Rejected<Datagram>> {
        let target = if self.owns_target(target) {
            Ok(target.address())
        } else {
            Err(Error::Stale)
        };
        self.enqueue(target, packet, completion)
    }

    fn enqueue(
        &mut self,
        target: Result<SocketAddr, Error>,
        packet: Datagram,
        #[cfg(feature = "transport")] completion: Option<gnunet_resources::PackedSlot>,
    ) -> Result<(), Rejected<Datagram>> {
        let target = if self.socket.is_none() {
            Err(Error::Stale)
        } else if self.has_pending_send() {
            Err(Error::Capacity)
        } else {
            target.and_then(|target| {
                if packet.bytes().len() > self.layout().maximum_transmitted() {
                    Err(Error::TooLarge)
                } else {
                    Ok(target)
                }
            })
        };
        let target = match target {
            Ok(target) => target,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: packet,
                });
            }
        };
        self.send_slot = SendSlot::Queued(Pending {
            target,
            packet,
            #[cfg(feature = "transport")]
            completion,
        });
        Ok(())
    }

    #[cfg(feature = "transport")]
    pub(crate) fn pending_completion(&self) -> Option<gnunet_resources::PackedSlot> {
        self.send_slot
            .pending()
            .and_then(|pending| pending.completion)
    }
    /// Inspect retained original TX bytes, including while its wait was cancelled.
    #[must_use]
    pub fn pending(&self) -> Option<(SocketAddr, &Datagram)> {
        self.send_slot
            .pending()
            .map(|pending| (pending.target, &pending.packet))
    }
    /// Explicitly cancel only the original native TX owner. Its core preparation
    /// has already burned a BOX sequence and no grant is fabricated by cancellation.
    pub fn cancel_send(&mut self) -> Option<(SocketAddr, Datagram)> {
        self.send_slot
            .take()
            .map(|pending| (pending.target, pending.packet))
    }
    /// Send the whole immutable datagram in one syscall. Pending and errors retain
    /// the same original packet; no suffix send or local delivery receipt exists.
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Sent, SocketError>> {
        let socket = self.socket.as_ref().ok_or(Error::Stale)?;
        let pending = self.send_slot.pending().ok_or(Error::NotReady)?;
        match socket
            .io
            .poll_send_to(cx, pending.packet.bytes(), pending.target)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(SocketError::Io(error))),
            Poll::Ready(Ok(n)) => {
                if n != pending.packet.bytes().len() {
                    return Poll::Ready(Err(SocketError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "atomic UDP send returned a short extent",
                    ))));
                }
                let sent = Sent {
                    operation: pending.packet.operation(),
                    target: pending.target,
                    bytes: n,
                };
                let completed = self.send_slot.take().ok_or(Error::NotReady)?;
                self.send_slot = SendSlot::Idle(completed.packet.into_buffer());
                Poll::Ready(Ok(sent))
            }
        }
    }
    /// Await the same retained original TX. Dropping this future keeps ownership.
    pub async fn send(&mut self) -> Result<Sent, SocketError> {
        std::future::poll_fn(|cx| self.poll_send(cx)).await
    }
    /// Read one actual datagram, reserving receive storage only on readiness.
    /// Repeated polls return the same receipt until explicit consumption; waiting
    /// cancellation cannot consume a second packet or lose the original payload.
    ///
    /// # Errors
    /// Storage exhaustion returns [`Error::Capacity`] before receiving a packet.
    /// Native readiness and receive errors retain their original cause.
    pub fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<Result<Receipt, SocketError>> {
        if let Some(received) = &self.received {
            return Poll::Ready(Ok(self.receipt(&received.packet)));
        }
        let socket = self.socket.as_ref().ok_or(Error::Stale)?;
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        match socket.receive.poll_recv_from(&socket.io, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(DatagramReceiveError::Socket(error))) => Poll::Ready(Err(error.into())),
            Poll::Ready(Err(DatagramReceiveError::Allocation(_))) => {
                Poll::Ready(Err(Error::Capacity.into()))
            }
            Poll::Ready(Ok(DatagramRead::Oversized { .. })) => {
                Poll::Ready(Err(Error::TooLarge.into()))
            }
            Poll::Ready(Ok(DatagramRead::Complete(packet))) => {
                let packet = packet.into_retained();
                self.generation = generation;
                let receipt = self.receipt(&packet);
                self.received = Some(PendingReceive {
                    packet,
                    #[cfg(feature = "transport")]
                    parked: false,
                });
                Poll::Ready(Ok(receipt))
            }
        }
    }

    fn receipt(&self, packet: &ReceivedDatagram<'_>) -> Receipt {
        Receipt {
            owner: self.owner,
            generation: self.generation,
            address: packet.source(),
            bytes: packet.bytes().len(),
        }
    }

    /// Await the same original RX slot. Dropping this future keeps ownership.
    pub async fn receive(&mut self) -> Result<Receipt, SocketError> {
        std::future::poll_fn(|cx| self.poll_receive(cx)).await
    }
    /// Borrow only this original socket/generation's actual payload extent.
    pub fn bytes(&self, receipt: Receipt) -> Result<&[u8], Error> {
        self.check_receipt(receipt)?;
        let received = self.received.as_ref().ok_or(Error::Stale)?;
        Ok(received.packet.bytes())
    }

    fn check_receipt(&self, receipt: Receipt) -> Result<(), Error> {
        if receipt.owner != self.owner || receipt.generation != self.generation {
            Err(Error::Stale)
        } else {
            Ok(())
        }
    }

    /// Release a disproportionately large receive lease once handling has to wait.
    #[cfg(feature = "transport")]
    pub(crate) fn park_received(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.check_receipt(receipt)?;
        let received = self.received.as_mut().ok_or(Error::Stale)?;
        if !std::mem::replace(&mut received.parked, true) {
            // If allocation fails, keep the original receipt and lease.
            let _compacted = received.packet.try_compact();
        }
        Ok(())
    }

    #[cfg(all(test, feature = "transport"))]
    pub(crate) fn received_backing_bytes(&self) -> Option<usize> {
        Some(self.received.as_ref()?.packet.retained_bytes())
    }

    /// Retire exactly the original datagram after authentication or explicit
    /// rejection. Plaintext/ciphertext scratch is erased before the next receive.
    pub fn consume(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.bytes(receipt)?;
        self.received = None;
        Ok(())
    }
    /// This owner has released its socket handle. Other explicit Arc owners may
    /// still retain the OS descriptor; this is distinct from having no IO debt.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.socket.is_none()
    }
    /// No retained native send or received datagram remains. An open socket by
    /// itself is not a callback, delivery receipt or hidden background operation.
    #[must_use]
    pub const fn is_quiescent(&self) -> bool {
        !self.has_pending_send() && self.received.is_none()
    }
    /// Retire the real socket and erase buffered original data. Prepared unsent
    /// packet owners drop here; their cryptographic sequences remain burned.
    pub fn close(&mut self) {
        drop(self.socket.take());
        self.retire_packets();
    }
    /// Retire original packet slots while the process keeps its sole socket
    /// reader. Old receipts cannot regain access after a generation cut.
    pub(crate) fn retire_packets(&mut self) {
        #[cfg(feature = "transport")]
        {
            self.discovery = None;
        }
        self.send_slot = SendSlot::default();
        self.received = None;
    }
}
