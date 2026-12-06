//! Caller-driven UDP host for the official raw GNUnet DNSSTUB API.
//!
//! Construction and configuration perform no network I/O. `resolve` copies the
//! query and draws OS entropy explicitly; it neither opens a socket nor sends.
//! `drive` requires a Tokio runtime with I/O and time enabled. No detached task,
//! ambient DNS configuration, DNS-ID/QR validation or request timeout is added.
//! Datagram callbacks remain live, and retries continue, until cancel or stop.
#![forbid(unsafe_code)]

mod admission;
mod sockets;
pub use admission::{resolve_vacant_with_system_entropy, resolve_with_system_entropy};
use gnunet_dnsstub::{Action, HeapDnsStub as Core};
pub use gnunet_dnsstub::{
    Admission, DropReason, Family, RequestId, ServerId, SocketId, Stopped, UnverifiedDatagram,
};
pub use gnunet_service_runtime::network::{DatagramPayload, DatagramScratch};
use gnunet_service_runtime::network::{
    DatagramRead, DatagramReceiveError, ReceivedDatagram, SocketPolicy,
};
use gnunet_types::{Duration, Error, MonoInstant};
use socket2::SockRef;
use sockets::Sockets;
use std::{
    fmt,
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    task::{Context, Poll},
    time::Duration as StdDuration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, Sleep},
};

/// Host admission or clock failure. UDP syscall outcomes are observable events,
/// and do not become synthetic terminal DNS request failures.
#[derive(Debug)]
pub enum HostError {
    /// The bounded pure owner rejected an operation.
    Core(Error),
    /// System entropy was unavailable before admission mutated the owner.
    Entropy(getrandom::Error),
    /// Native socket preparation failed before query admission.
    Preparation(io::Error),
}
impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "DNSSTUB owner: {e}"),
            Self::Entropy(e) => write!(f, "DNSSTUB system entropy: {e}"),
            Self::Preparation(error) => write!(f, "DNSSTUB socket preparation: {error}"),
        }
    }
}
impl std::error::Error for HostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            Self::Entropy(error) => Some(error),
            Self::Preparation(error) => Some(error),
        }
    }
}
impl From<io::Error> for HostError {
    fn from(error: io::Error) -> Self {
        Self::Preparation(error)
    }
}

impl From<Error> for HostError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}

/// Whether callback dispatch should keep driving or return to its caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    /// Continue waiting for responses/retries within the same caller budget.
    Continue,
    /// Return immediately after this event; all owner state remains live.
    Return,
}
/// Why a drive operation returned. Caller budget expiry is never a DNS timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// The callback requested an early return after a real effect/datagram.
    Activity,
    /// Only the caller's drive wait budget elapsed; no result was fabricated.
    WaitDeadline,
    /// Stop invalidated all requests and closed both cached socket families.
    Stopped,
}
/// A local datagram discard, with no terminal result callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Discard {
    /// Raw official source/minimum-header/read-interest filter.
    Core(DropReason),
    /// At least limit+1 bytes arrived; truncated data is never delivered.
    Oversize {
        /// Configured maximum response length.
        limit: usize,
    },
}
/// Synchronous actual I/O observations, including the original receive buffer loan.
#[derive(Debug)]
pub enum Event<'a> {
    /// The lazy bind/registration really completed or failed.
    SocketOpened {
        /// Exact original cache generation.
        socket: SocketId,
        /// Bound address on success; original error on failure.
        result: io::Result<SocketAddr>,
    },
    /// One real nonblocking send syscall was attempted. Failure retains both
    /// this request and its cached socket; the already scheduled retry continues.
    Sent {
        /// Original request using this send.
        request: RequestId,
        /// Exact original cached socket.
        socket: SocketId,
        /// Actual destination passed to sendto.
        destination: SocketAddr,
        /// Actual syscall byte count or error, never a response acknowledgement.
        result: io::Result<usize>,
    },
    /// Raw source-matching data, without DNS-ID/QR validation or completion.
    Datagram(Datagram<'a>),
    /// One consumed packet was ignored; its truncated bytes are not exposed.
    Discarded {
        /// Original cache generation that consumed the datagram.
        socket: SocketId,
        /// Actual sender.
        source: SocketAddr,
        /// Exact local rejection reason.
        reason: Discard,
    },
    /// One receive failed independently of the cached socket's lifetime. This
    /// identifies no sender or outcome for an earlier send; retries remain live.
    ReceiveRejected {
        /// Original socket generation, still retained.
        socket: SocketId,
        /// Actual isolated native receive error, without packet bytes.
        error: io::Error,
    },
    /// A receive syscall failed and only its socket generation was closed.
    ReceiveFailed {
        /// Invalidated cached socket generation.
        socket: SocketId,
        /// Actual receive error.
        error: io::Error,
    },
}

/// Complete source-matching data and its original DNSSTUB request token.
///
/// Source matching does not authenticate the data or match its DNS ID.
#[derive(Debug)]
pub struct Datagram<'a> {
    request: RequestId,
    packet: ReceivedDatagram<'a>,
}

impl Datagram<'_> {
    /// Borrow the original token, numeric sender and complete wire bytes.
    #[must_use]
    pub fn as_unverified(&self) -> UnverifiedDatagram<'_> {
        UnverifiedDatagram {
            request: self.request,
            source: self.packet.source(),
            bytes: self.packet.bytes(),
        }
    }

    /// Keep the original receive buffer and token beyond this callback.
    ///
    /// No bytes are copied. Dropping the returned datagram releases its buffer
    /// for reuse; other receives may need temporary storage while it is held.
    #[must_use]
    pub fn into_retained(self) -> Datagram<'static> {
        Datagram {
            request: self.request,
            packet: self.packet.into_retained(),
        }
    }

    /// Prepare a downstream reply. The caller's validator checks the original
    /// request, source and message and returns the downstream transaction ID.
    ///
    /// Large replies keep the original receive storage. A small reply releases
    /// a disproportionately large receive buffer for reuse.
    ///
    /// # Errors
    /// Returns the validator's error unchanged, or a capacity error if the
    /// small payload cannot be compacted.
    pub fn into_reply<E: From<Error>>(
        self,
        validate: impl FnOnce(UnverifiedDatagram<'_>) -> Result<[u8; 2], E>,
    ) -> Result<DatagramPayload, E> {
        let id = validate(self.as_unverified())?;
        self.packet.into_payload_with_prefix(id).map_err(E::from)
    }
}

struct ReservedSocket {
    id: SocketId,
    local: SocketAddr,
    _socket: std::sync::Arc<UdpSocket>,
}
/// Original bound DNSSTUB ports retained independently of logical request state.
/// Keep this lease until every capture filter exempting those ports is closed.
/// Dropping or stopping the stub alone does not release these socket objects.
pub struct SocketReservations {
    sockets: Vec<ReservedSocket>,
}
impl std::fmt::Debug for SocketReservations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsSocketReservations")
            .field("sockets", &self.sockets.len())
            .finish()
    }
}
impl SocketReservations {
    /// Retain these exact original UDP sockets for another asynchronous owner.
    /// Only the bounded reservation list is allocated; no socket is opened,
    /// duplicated or sent through, and original cache identities stay intact.
    ///
    /// # Errors
    /// Preserves allocation failure before cloning any socket owner.
    pub fn try_clone(&self) -> io::Result<Self> {
        let mut sockets = Vec::new();
        sockets
            .try_reserve_exact(self.sockets.len())
            .map_err(io::Error::other)?;
        sockets.extend(self.sockets.iter().map(|original| ReservedSocket {
            id: original.id,
            local: original.local,
            _socket: std::sync::Arc::clone(&original._socket),
        }));
        Ok(Self { sockets })
    }

    /// Verify the lease still names this stub's original open cache objects.
    pub fn belongs_to<const R: usize, const N: usize, const S: usize>(
        &self,
        stub: &DnsStub<R, N, S>,
    ) -> bool {
        !stub.core.is_stopped()
            && self.sockets.len() == stub.core.slot_count()
            && self.sockets.iter().all(|reserved| {
                stub.caches.get(reserved.id).is_some_and(|cached| {
                    stub.core.owns_socket(cached.id)
                        && std::sync::Arc::ptr_eq(&cached.socket, &reserved._socket)
                })
            })
    }
    /// Borrow the actual original UDP socket owners for native policy setup.
    #[cfg(any(windows, target_os = "linux"))]
    pub fn sockets(&self) -> impl ExactSizeIterator<Item = &UdpSocket> + '_ {
        self.sockets.iter().map(|socket| socket._socket.as_ref())
    }
    /// Immutable original cache tokens and numeric wildcard/port bindings.
    pub fn endpoints(&self) -> impl ExactSizeIterator<Item = (SocketId, SocketAddr)> + '_ {
        self.sockets.iter().map(|socket| (socket.id, socket.local))
    }
}
#[derive(Default)]
struct RetryTimer {
    at: Option<MonoInstant>,
    sleep: Option<Pin<Box<Sleep>>>,
}
fn clock(epoch: Instant) -> Result<MonoInstant, Error> {
    u64::try_from(epoch.elapsed().as_micros())
        .map(MonoInstant)
        .map_err(|_| Error::Overflow)
}
fn stop<const R: usize, const N: usize, const S: usize>(
    core: &mut Core<R, N, S>,
    caches: &mut Sockets,
    timer: &mut RetryTimer,
) -> Stopped {
    let stopped = core.stop();
    clear_socket_cache(caches, timer);
    stopped
}
fn clear_socket_cache(caches: &mut Sockets, timer: &mut RetryTimer) {
    caches.clear();
    *timer = RetryTimer::default();
}
/// Restricted synchronous callback operations. Mutations take effect before the
/// next packet/effect is polled. Stop releases this stub's socket references.
/// Resolve returns its evicted failure token explicitly, even within callbacks.
pub struct CallbackContext<'a, const R: usize, const N: usize, const S: usize> {
    core: &'a mut Core<R, N, S>,
    caches: &'a mut Sockets,
    timer: &'a mut RetryTimer,
    epoch: Instant,
}
impl<const R: usize, const N: usize, const S: usize> CallbackContext<'_, R, N, S> {
    /// Add a literal IP at port53 without hostname/system-DNS lookup.
    pub fn add_dns_ip(&mut self, ip: &str) -> Result<ServerId, Error> {
        self.core.add_dns_ip(ip)
    }
    /// Add an explicit copied endpoint at the configured list head.
    pub fn add_dns_sa(&mut self, endpoint: SocketAddr) -> Result<ServerId, Error> {
        self.core.add_dns_sa(endpoint)
    }
    /// Change future retry periods without moving the previously due retry.
    pub fn set_retry(&mut self, retry: Duration) -> Result<(), Error> {
        self.core.set_retry(retry)
    }
    /// Copy a new request and draw OS entropy, without network I/O. A replaced
    /// request's explicit failure is Admission.evicted; it is not silently lost.
    #[must_use = "Inspect Admission.evicted and notify that original request of replacement failure."]
    pub fn resolve(&mut self, query: &[u8]) -> Result<Admission, HostError> {
        resolve_with_system_entropy(self.core, query, clock(self.epoch)?)
    }
    /// Retained packet for this exact active request, used by the UDP runtime.
    /// This read proves neither transmission nor response validity.
    pub fn query(&self, request: RequestId) -> Result<&[u8], Error> {
        self.core.query(request)
    }
    /// Cancel one current request, retaining both cached sockets for reuse.
    pub fn resolve_cancel(&mut self, request: RequestId) -> Result<(), Error> {
        self.core.resolve_cancel(request)
    }
    /// Invalidate all callbacks and release cached sockets; capture leases may retain them.
    pub fn stop(&mut self) -> Stopped {
        stop(self.core, self.caches, self.timer)
    }
    /// Whether the exact original request token is still active.
    #[must_use]
    pub fn owns_request(&self, request: RequestId) -> bool {
        self.core.owns_request(request)
    }
    /// Count of real cached sockets, including canceled request slots.
    #[must_use]
    pub fn cached_socket_count(&self) -> usize {
        self.caches.len()
    }
}
/// All seven official stub operations with a caller-driven UDP runtime.
/// R bounds request slots, N copied query bytes and S explicit server entries.
/// At most two actual sockets are retained per slot, independently by family.
pub struct DnsStub<const R: usize, const N: usize, const S: usize> {
    core: Core<R, N, S>,
    caches: Sockets,
    datagrams: DatagramScratch,
    epoch: Instant,
    timer: RetryTimer,
    action_first: bool,
    reserved: Option<Family>,
    socket_policy: SocketPolicy,
}
impl<const R: usize, const N: usize, const S: usize> DnsStub<R, N, S> {
    /// Construct outside or inside Tokio, without opening sockets. Responses are
    /// limited explicitly (12..=65535). Receive storage is allocated on first
    /// readiness and includes an extra byte to detect oversized datagrams.
    pub fn start(num_sockets: usize, max_response: usize) -> Result<Self, Error> {
        Self::start_with_socket_policy(num_sockets, max_response, SocketPolicy::default())
    }

    /// Construct without opening sockets and keep the original preparation
    /// policy for all future opens, including after network changes or retries.
    pub fn start_with_socket_policy(
        num_sockets: usize,
        max_response: usize,
        socket_policy: SocketPolicy,
    ) -> Result<Self, Error> {
        Self::start_with_datagram_scratch(
            num_sockets,
            DatagramScratch::new(max_response)?,
            socket_policy,
        )
    }

    /// Construct a stub with independent sockets, requests and retry state.
    /// A cloned workspace reuses receive storage across those stubs. Its
    /// packet limit must be at least one DNS header (12 bytes).
    pub fn start_with_datagram_scratch(
        num_sockets: usize,
        datagrams: DatagramScratch,
        socket_policy: SocketPolicy,
    ) -> Result<Self, Error> {
        if datagrams.maximum() < 12 {
            return Err(Error::InvalidInput);
        }
        let core = gnunet_dnsstub::DnsStub::<R, N, S>::start_heap(num_sockets)?;
        let caches = Sockets::new(core.slot_count())?;
        Ok(Self {
            core,
            caches,
            datagrams,
            epoch: Instant::now(),
            timer: RetryTimer::default(),
            action_first: true,
            reserved: None,
            socket_policy,
        })
    }
    /// Add an explicit numeric IP at port53. No hostname lookup is performed.
    pub fn add_dns_ip(&mut self, ip: &str) -> Result<ServerId, Error> {
        self.core.add_dns_ip(ip)
    }
    /// Add an explicit endpoint at the configured list head, retaining duplicates.
    pub fn add_dns_sa(&mut self, endpoint: SocketAddr) -> Result<ServerId, Error> {
        self.core.add_dns_sa(endpoint)
    }
    /// Iterate the original registered endpoints in first-attempt order.
    pub fn server_endpoints(&self) -> impl ExactSizeIterator<Item = SocketAddr> + '_ {
        self.core.server_endpoints()
    }
    /// Replace all upstreams in preference order, retiring the original
    /// requests and native sockets. Empty disables new admission. Reserved
    /// capture sockets are immutable and refuse replacement.
    pub fn replace_servers(&mut self, endpoints: &[SocketAddr]) -> Result<(), Error> {
        if self.core.is_stopped() {
            return Err(Error::Closed);
        }
        if endpoints.len() > S {
            return Err(Error::Capacity);
        }
        if self.reserved.is_some() {
            return Err(Error::Conflict);
        }
        self.core.replace_servers(endpoints)?;
        clear_socket_cache(&mut self.caches, &mut self.timer);
        Ok(())
    }
    /// Change future retry periods without resetting already scheduled work.
    pub fn set_retry(&mut self, retry: Duration) -> Result<(), Error> {
        self.core.set_retry(retry)
    }
    /// Copy a query and use OS entropy for unbiased slot selection. No network
    /// I/O occurs until drive; evicted is a required original failure notification.
    #[must_use = "Inspect Admission.evicted and notify that original request of replacement failure."]
    pub fn resolve(&mut self, query: &[u8]) -> Result<Admission, HostError> {
        resolve_with_system_entropy(&mut self.core, query, clock(self.epoch)?)
    }
    /// Copy a query into an empty slot without replacing any live request.
    ///
    /// # Errors
    /// Preserves DNSSTUB capacity, query, clock and entropy failures.
    pub fn resolve_vacant(&mut self, query: &[u8]) -> Result<RequestId, HostError> {
        resolve_vacant_with_system_entropy(&mut self.core, query, clock(self.epoch)?)
    }
    /// Whether a live request must retire before a slot can accept new work.
    /// Generation exhaustion is a permanent refusal rather than a wait.
    #[must_use]
    pub fn vacant_admission_blocked(&self) -> bool {
        self.core.vacant_admission_blocked()
    }
    /// Retained packet for this exact active request, used by the UDP runtime.
    /// This read proves neither transmission nor response validity.
    pub fn query(&self, request: RequestId) -> Result<&[u8], Error> {
        self.core.query(request)
    }
    /// Cancel without callback or network message, retaining both cached sockets.
    pub fn resolve_cancel(&mut self, request: RequestId) -> Result<(), Error> {
        self.core.resolve_cancel(request)
    }
    /// Stop all logical work and close even canceled slots' real socket owners.
    pub fn stop(&mut self) -> Stopped {
        stop(&mut self.core, &mut self.caches, &mut self.timer)
    }
    /// Whether this exact request remains active.
    #[must_use]
    pub fn owns_request(&self, request: RequestId) -> bool {
        self.core.owns_request(request)
    }
    /// Active requests, independent of duplicate response datagrams.
    #[must_use]
    pub fn pending_requests(&self) -> usize {
        self.core.pending_requests()
    }
    /// Whether stop permanently closed this owner.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.core.is_stopped()
    }
    /// Current retry setting, not the caller's drive budget.
    #[must_use]
    pub fn retry(&self) -> Duration {
        self.core.retry()
    }
    /// Existing absolute owner retry time in microseconds from construction.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        self.core.next_wakeup()
    }
    /// Configured slots available for requests and per-family socket caches.
    #[must_use]
    pub const fn slot_count(&self) -> usize {
        self.core.slot_count()
    }
    /// Number of actual sockets retained, including canceled request slots.
    #[must_use]
    pub fn cached_socket_count(&self) -> usize {
        self.caches.len()
    }
    /// Actual bound address and exact cache token, without an extra syscall.
    #[must_use]
    pub fn cached_socket(&self, slot: usize, family: Family) -> Option<(SocketId, SocketAddr)> {
        self.caches.at(slot, family).map(|c| (c.id, c.local))
    }
    /// Bind every configured slot for one family, then freeze the socket set.
    /// Use before capture-filter installation and before admitting queries. No
    /// packet is sent. Binding failure stops this stub and closes partial preparation;
    /// preflight refusal leaves existing requests unchanged.
    /// The returned lease retains the original bound sockets through stub stop.
    pub fn reserve_sockets(&mut self, family: Family) -> Result<SocketReservations, HostError> {
        if self.core.is_stopped() {
            return Err(Error::Closed.into());
        }
        if self.reserved.is_some() || self.cached_socket_count() != 0 {
            return Err(Error::Conflict.into());
        }
        let mut sockets = Vec::new();
        sockets
            .try_reserve_exact(self.core.slot_count())
            .map_err(io::Error::other)?;
        let first = self.core.prepare_socket(0, family)?;
        let prepared = (|| -> Result<(), HostError> {
            for slot in 0..self.core.slot_count() {
                let id = if slot == 0 {
                    first
                } else {
                    self.core.prepare_socket(slot, family)?
                };
                let local = self.open_cached(id)??;
                let cached = self.caches.get(id).ok_or(Error::StaleGeneration)?;
                sockets.push(ReservedSocket {
                    id,
                    local,
                    _socket: std::sync::Arc::clone(&cached.socket),
                });
            }
            Ok(())
        })();
        if let Err(error) = prepared {
            self.stop();
            return Err(error);
        }
        self.reserved = Some(family);
        Ok(SocketReservations { sockets })
    }
    fn bind(policy: &SocketPolicy, socket: SocketId) -> io::Result<(SocketAddr, UdpSocket)> {
        let address = match socket.family() {
            Family::V4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            Family::V6 => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let raw = policy.open_udp(address)?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsSocket;
            gnunet_native::network::set_exclusive_address_use(raw.as_socket())?;
            gnunet_native::network::suppress_udp_connection_resets(raw.as_socket())?;
        }
        if socket.family() == Family::V6 {
            raw.set_only_v6(true)?;
        }
        raw.set_nonblocking(true)?;
        raw.bind(&address.into())?;
        let standard: std::net::UdpSocket = raw.into();
        let local = standard.local_addr()?;
        Ok((local, UdpSocket::from_std(standard)?))
    }
    fn open_cached(&mut self, socket: SocketId) -> Result<io::Result<SocketAddr>, Error> {
        let result = if self.reserved.is_some() {
            Err(io::Error::other(
                "reserved DNSSTUB sockets cannot be replaced or extended",
            ))
        } else {
            self.caches
                .open(socket, || Self::bind(&self.socket_policy, socket))
        };
        if let Err(error) = self.core.socket_opened(socket, result.is_ok()) {
            if result.is_ok() {
                self.caches.retire(socket, false);
            }
            return Err(error);
        }
        Ok(result)
    }
    fn context(&mut self) -> CallbackContext<'_, R, N, S> {
        CallbackContext {
            core: &mut self.core,
            caches: &mut self.caches,
            timer: &mut self.timer,
            epoch: self.epoch,
        }
    }
    fn action(
        &mut self,
        action: Action,
        callback: &mut impl FnMut(Event<'_>, &mut CallbackContext<'_, R, N, S>) -> Flow,
    ) -> Result<Flow, HostError> {
        let event = match action {
            Action::OpenSocket { socket } => Event::SocketOpened {
                socket,
                result: self.open_cached(socket)?,
            },
            Action::Send {
                attempt,
                request,
                socket,
                destination,
                len,
            } => {
                let cached = self.caches.get(socket).ok_or(Error::StaleGeneration)?;
                let bytes = self.core.query(request)?;
                if bytes.len() != len {
                    return Err(Error::InvalidInput.into());
                }
                // Exactly one real syscall, bypassing Tokio's initial readiness
                // cache. All send errors keep the request/socket and its retry.
                let result =
                    SockRef::from(cached.socket.as_ref()).send_to(bytes, &destination.into());
                for id in self.core.sent(attempt)?.into_iter().flatten() {
                    self.caches.arm(id)?;
                }
                Event::Sent {
                    request,
                    socket,
                    destination,
                    result,
                }
            }
        };
        Ok(callback(event, &mut self.context()))
    }
    fn receive_failed(
        &mut self,
        socket: SocketId,
        error: io::Error,
        callback: &mut impl FnMut(Event<'_>, &mut CallbackContext<'_, R, N, S>) -> Flow,
    ) -> Result<Flow, HostError> {
        if gnunet_native::network::isolated_datagram_receive_error(&error) {
            if self
                .core
                .readable_socket_at(socket.slot() as usize, socket.family())
                != Some(socket)
            {
                return Err(Error::StaleGeneration.into());
            }
            return Ok(callback(
                Event::ReceiveRejected { socket, error },
                &mut self.context(),
            ));
        }
        // Validate the original core generation before dropping any real owner.
        // A stale read result cannot close its replacement cache generation.
        self.core.socket_failed(socket)?;
        self.caches.retire(socket, self.reserved.is_some());
        Ok(callback(
            Event::ReceiveFailed { socket, error },
            &mut self.context(),
        ))
    }
    fn poll_receive(
        &mut self,
        context: &mut Context<'_>,
        callback: &mut impl FnMut(Event<'_>, &mut CallbackContext<'_, R, N, S>) -> Flow,
    ) -> Result<Option<Flow>, HostError> {
        let (id, error) = {
            let Poll::Ready((id, result)) = self.caches.poll(context, &self.datagrams, |id| {
                self.core
                    .readable_socket_at(id.slot() as usize, id.family())
                    == Some(id)
            }) else {
                return Ok(None);
            };
            match result {
                Err(error) => (id, error),
                Ok(datagram) => {
                    let event = match datagram {
                        DatagramRead::Complete(packet) => {
                            let source = packet.source();
                            match self.core.receive(id, source, packet.bytes()) {
                                Ok(data) => Event::Datagram(Datagram {
                                    request: data.request,
                                    packet,
                                }),
                                Err(reason) => Event::Discarded {
                                    socket: id,
                                    source,
                                    reason: Discard::Core(reason),
                                },
                            }
                        }
                        DatagramRead::Oversized { source, .. } => Event::Discarded {
                            socket: id,
                            source,
                            reason: Discard::Oversize {
                                limit: self.datagrams.maximum(),
                            },
                        },
                    };
                    let mut callback_context = CallbackContext {
                        core: &mut self.core,
                        caches: &mut self.caches,
                        timer: &mut self.timer,
                        epoch: self.epoch,
                    };
                    return Ok(Some(callback(event, &mut callback_context)));
                }
            }
        };
        match error {
            DatagramReceiveError::Socket(error) => {
                self.receive_failed(id, error, callback).map(Some)
            }
            DatagramReceiveError::Allocation(_) => Err(Error::Capacity.into()),
        }
    }
    fn poll_retry(&mut self, context: &mut Context<'_>) -> Result<Poll<()>, HostError> {
        let next = self.core.next_wakeup();
        if next != self.timer.at {
            self.timer.at = next;
            if let Some(at) = next {
                let deadline = self
                    .epoch
                    .checked_add(StdDuration::from_micros(at.0))
                    .ok_or(Error::Overflow)?;
                if let Some(sleep) = self.timer.sleep.as_mut() {
                    sleep.as_mut().reset(deadline);
                } else {
                    self.timer.sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
                }
            } else {
                self.timer.sleep = None;
            }
        }
        Ok(self
            .timer
            .sleep
            .as_mut()
            .map_or(Poll::Pending, |sleep| sleep.as_mut().poll(context)))
    }
    fn poll_drive(
        &mut self,
        context: &mut Context<'_>,
        mut budget: Pin<&mut Option<Sleep>>,
        callback: &mut impl FnMut(Event<'_>, &mut CallbackContext<'_, R, N, S>) -> Flow,
    ) -> Poll<Result<Progress, HostError>> {
        for _ in 0..32 {
            if self.core.is_stopped() {
                return Poll::Ready(Ok(Progress::Stopped));
            }
            if budget
                .as_mut()
                .as_pin_mut()
                .is_some_and(|sleep| Instant::now() >= sleep.deadline())
            {
                return Poll::Ready(Ok(Progress::WaitDeadline));
            }
            let flow = if self.action_first {
                if let Some(action) = self.core.next_action(clock(self.epoch)?)? {
                    self.action_first = false;
                    Some(self.action(action, callback)?)
                } else if let Some(flow) = self.poll_receive(context, callback)? {
                    self.action_first = true;
                    Some(flow)
                } else {
                    None
                }
            } else if let Some(flow) = self.poll_receive(context, callback)? {
                self.action_first = true;
                Some(flow)
            } else if let Some(action) = self.core.next_action(clock(self.epoch)?)? {
                self.action_first = false;
                Some(self.action(action, callback)?)
            } else {
                None
            };
            if let Some(flow) = flow {
                if self.core.is_stopped() {
                    return Poll::Ready(Ok(Progress::Stopped));
                }
                if flow == Flow::Return {
                    return Poll::Ready(Ok(Progress::Activity));
                }
                continue;
            }
            if self.poll_retry(context)?.is_ready() {
                continue;
            }
            // The timer wakes an idle turn; its resolution cannot admit work past the deadline.
            if budget
                .as_mut()
                .as_pin_mut()
                .is_some_and(|sleep| sleep.poll(context).is_ready())
            {
                return Poll::Ready(Ok(Progress::WaitDeadline));
            }
            return Poll::Pending;
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
    /// Wait and dispatch real events until Flow::Return, stop, or the caller's
    /// wait deadline. Dropping this future retains socket owners, copied query,
    /// absolute retry schedule and pending work; it never cancels a DNS request.
    /// Effects are committed synchronously within one poll, with no await gap.
    pub async fn drive(
        &mut self,
        deadline: Option<Instant>,
        mut callback: impl FnMut(Event<'_>, &mut CallbackContext<'_, R, N, S>) -> Flow,
    ) -> Result<Progress, HostError> {
        let mut budget = pin!(deadline.map(tokio::time::sleep_until));
        std::future::poll_fn(|context| self.poll_drive(context, budget.as_mut(), &mut callback))
            .await
    }
}
impl<const R: usize, const N: usize, const S: usize> Drop for DnsStub<R, N, S> {
    fn drop(&mut self) {
        let _stopped = self.stop();
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn heap_tables_keep_the_native_owner_independent_of_capacity() -> Result<(), gnunet_types::Error>
    {
        use super::DnsStub;
        use gnunet_types::Error;

        type Small = DnsStub<1, 16, 1>;
        type Resolver = DnsStub<128, 271, 128>;
        if size_of::<Small>() != size_of::<Resolver>() {
            return Err(Error::Conflict);
        }
        let stub = Resolver::start(3, 512)?;
        if stub.slot_count() != 3
            || stub.cached_socket_count() != 0
            || stub.datagrams.maximum() != 512
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    #[test]
    fn injected_receive_failure_reopens_only_its_generation_and_rejects_old_result()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{DnsStub, Event, Family, Flow, HostError};
        use gnunet_types::{Duration, Error};
        use std::{
            io,
            net::{Ipv4Addr, Ipv6Addr},
            time::Duration as StdDuration,
        };
        use tokio::{net::UdpSocket, time::Instant};
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let four = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let six = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await?;
                let mut h = DnsStub::<1, 32, 4>::start(1, 64)?;
                h.add_dns_sa(four.local_addr()?)?;
                h.add_dns_sa(six.local_addr()?)?;
                h.set_retry(Duration(0))?;
                let request = h.resolve(b"reopen")?.request;
                for _ in 0..2 {
                    let mut sent = false;
                    h.drive(
                        Some(Instant::now() + StdDuration::from_secs(1)),
                        |event, _| {
                            if let Event::Sent { result, .. } = event {
                                assert!(result.is_ok());
                                sent = true;
                                Flow::Return
                            } else {
                                Flow::Continue
                            }
                        },
                    )
                    .await?;
                    assert!(sent);
                }
                let old6 = h.cached_socket(0, Family::V6).ok_or("no v6 cache")?;
                let old4 = h.cached_socket(0, Family::V4).ok_or("no v4 cache")?;
                let mut isolated = 0;
                h.receive_failed(
                    old6.0,
                    io::Error::from(io::ErrorKind::ConnectionRefused),
                    &mut |event, ctx| {
                        if let Event::ReceiveRejected { socket, error } = event {
                            assert_eq!(socket, old6.0);
                            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
                            isolated += 1;
                        }
                        assert_eq!(ctx.cached_socket_count(), 2);
                        Flow::Return
                    },
                )?;
                assert_eq!(isolated, 1);
                assert_eq!(h.cached_socket(0, Family::V6), Some(old6));
                assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
                assert!(h.owns_request(request));
                let mut failed = 0;
                // Inject only the receive syscall error seam, never pretend an OS
                // receive actually returned this error. Both caches above are real.
                h.receive_failed(
                    old6.0,
                    io::Error::from(io::ErrorKind::ConnectionReset),
                    &mut |event, ctx| {
                        if let Event::ReceiveFailed { socket, error } = event {
                            assert_eq!(socket, old6.0);
                            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                            failed += 1;
                        }
                        assert_eq!(ctx.cached_socket_count(), 1);
                        Flow::Return
                    },
                )?;
                assert_eq!(failed, 1);
                assert_eq!(h.cached_socket(0, Family::V6), None);
                assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
                assert!(h.owns_request(request));
                // The invalidated actual socket was dropped synchronously.
                let raw = socket2::Socket::new(
                    socket2::Domain::IPV6,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                raw.set_only_v6(true)?;
                raw.bind(&old6.1.into())?;
                drop(raw);
                let mut seen = None;
                h.drive(
                    Some(Instant::now() + StdDuration::from_secs(1)),
                    |event, _| {
                        if let Event::Sent { socket, result, .. } = event {
                            assert!(result.is_ok());
                            seen = Some(socket);
                            Flow::Return
                        } else {
                            Flow::Continue
                        }
                    },
                )
                .await?;
                let new = h
                    .cached_socket(0, Family::V6)
                    .ok_or("v6 was not reopened")?;
                assert_eq!(seen, Some(new.0));
                assert_eq!(new.0.generation(), old6.0.generation() + 1);
                assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
                let stale = h.receive_failed(
                    old6.0,
                    io::Error::from(io::ErrorKind::ConnectionReset),
                    &mut |_, _| {
                        failed += 1;
                        Flow::Return
                    },
                );
                assert!(matches!(
                    stale,
                    Err(HostError::Core(Error::StaleGeneration))
                ));
                assert_eq!(failed, 1);
                assert_eq!(h.cached_socket(0, Family::V6), Some(new));
                assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
                Ok::<(), Box<dyn std::error::Error>>(())
            })
    }
}
