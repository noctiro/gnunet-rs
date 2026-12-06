//! Actual finite GNUnet NAT-auto reachability test caller. A matched public
//! two-byte challenge is an unauthenticated network-path observation, not peer
//! identity or a cryptographic proof. No test-server ACK/cancel message exists.
#![forbid(unsafe_code)]
mod running;
mod sockets;
mod submissions;
pub use gnunet_client_host::{EndpointSource, LiveConfiguration, resolution};
/// Actual native-client PROGRAM command-line implementations.
#[cfg(any(feature = "auto-command", feature = "monitor-command"))]
pub mod cli;
pub use gnunet_nat::PortProtocol;
use gnunet_nat_client_host::{
    self as client, Deadlines, End as NatEnd, Registration, RegistrationRequest,
};
pub use gnunet_nat_client_host::{AddressId, Epoch, Instance, Profiles, Session};
use gnunet_service_runtime::clock::{Bounds, BoundsError, DeadlineGuard, RuntimeClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::nat::{self, Address, AddressWriter};
use running::{Listener, Running};
use std::{
    future::poll_fn,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;
/// Actual failure without fabricated NAT status or network success.
pub type Failure = Box<dyn std::error::Error>;
/// Which actual standardized test path is requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    /// Actual TCP challenge listener.
    Tcp,
    /// Actual UDP challenge listener.
    Udp,
    /// Official dummy-ICMP reversal technique; original protocol still explicit.
    Reversal {
        /// Original TCP6/UDP17 selector used in registration/test.
        protocol: PortProtocol,
    },
}
impl Transport {
    /// Protocol of the bound port and the NAT registration.
    pub const fn protocol(self) -> PortProtocol {
        match self {
            Self::Tcp => PortProtocol::Tcp,
            Self::Udp => PortProtocol::Udp,
            Self::Reversal { protocol } => protocol,
        }
    }
}
/// Explicit original resources. Targets/tombstones are never reused in one test.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum total original advertised-address targets, including retired ones.
    pub targets: usize,
    /// Maximum simultaneous accepted TCP challenge streams.
    pub incoming: usize,
    /// Maximum total accepted streams/datagrams in the original test.
    pub network_events: usize,
    /// Original accepted TCP input lifetime, capped by test hard bound.
    pub incoming_lifetime: Duration,
    /// Actual NAT client resources.
    pub registration: client::Limits,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            targets: 256,
            incoming: 32,
            network_events: 1024,
            incoming_lifetime: Duration::from_secs(5),
            registration: client::Limits::default(),
        }
    }
}
/// Original endpoints frozen coherently by a caller's LiveConfiguration owner.
pub struct Sources {
    /// Actual ordinary NAT service selector.
    pub nat: EndpointSource,
    /// Actual public gnunet-nat-server selector.
    pub test_server: EndpointSource,
}
/// Test inputs, before any native socket is opened.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Actual TCP/UDP/reversal test path.
    pub transport: Transport,
    /// Actual configured local test port (zero requests ephemeral bind).
    pub port: u16,
    /// Original NAT configuration section, without NUL.
    pub section: &'a [u8],
    /// Actual producer/consumer sockaddr ABIs.
    pub profiles: Profiles,
    /// Original absolute/native finite test bounds.
    pub bounds: Bounds,
}
/// Sealed matched original challenge observation. It proves no remote identity
/// and is never produced from a local write, EOF, timeout, or service hint alone.
#[derive(Clone, Copy, Debug)]
pub struct Observation<'id> {
    session: Session<'id>,
    epoch: Epoch<'id>,
    address: AddressId<'id>,
    target: u64,
    transport: Transport,
    remote: SocketAddr,
}
impl<'id> Observation<'id> {
    /// Original registration session.
    pub const fn session(self) -> Session<'id> {
        self.session
    }
    /// Original live physical NAT source.
    pub const fn epoch(self) -> Epoch<'id> {
        self.epoch
    }
    /// Original still-live advertised address allocation.
    pub const fn address(self) -> AddressId<'id> {
        self.address
    }
    /// Original target serial, never a wire RID.
    pub const fn target(self) -> u64 {
        self.target
    }
    /// Actual path used for this observation.
    pub const fn transport(self) -> Transport {
        self.transport
    }
    /// Actual packet/accepted-stream source, without authentication claim.
    pub const fn remote(self) -> SocketAddr {
        self.remote
    }
}
/// Actual finite result, retaining exact local/provider failure causes.
#[derive(Debug)]
pub enum Outcome<'id> {
    /// Actual original challenge received on actual listener/NAT MQ.
    Received(Observation<'id>),
    /// Original canonical or independent native deadline elapsed.
    Timeout,
    /// Explicit local cancellation; no wire cancellation is inferred.
    Cancelled,
    /// Actual original setup/provider/native failure.
    Failed(Failure),
}
/// Original terminal owner. NAT app contexts/callback are transferred instead
/// of discarded or rebound to a later session. Targets retain actual byte facts.
#[derive(Debug)]
pub struct End<'id> {
    /// Actual finite result.
    pub outcome: Outcome<'id>,
    /// Original registration physical-close outcome.
    pub registration: Option<NatEnd<'id>>,
    /// Original request send/retirement facts.
    pub targets: Vec<TargetEnd<'id>>,
}
/// One actual original test-server request's retained exposure.
#[derive(Clone, Copy, Debug)]
pub struct TargetEnd<'id> {
    /// Original target serial.
    pub target: u64,
    /// Original advertised address id.
    pub address: AddressId<'id>,
    /// Original actual NAT source epoch.
    pub epoch: Epoch<'id>,
    /// Actual whole/partial/no local frame bytes.
    pub bytes: usize,
    /// Whether all16 original bytes were locally written.
    pub written: bool,
    /// Whether this original address/source was retired before a result.
    pub retired: bool,
}
/// One actual caller-driven test step.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Actual terminal metadata and native callback/cache owners transfer without allocating after physical close"
)]
pub enum Progress<'id> {
    /// Actual bounded native/provider activity.
    Activity,
    /// Original16-byte request was completely locally written; no ACK/remote success.
    RequestWritten {
        /// Original target.
        target: u64,
        /// Original NAT address allocation.
        address: AddressId<'id>,
    },
    /// Terminal failure of one target; no request will be retried for it.
    TargetFailed {
        /// Original target.
        target: u64,
        /// Actual cause.
        error: Failure,
    },
    /// Actual terminal test result and original cleanup ownership.
    Ended(End<'id>),
    /// Caller observation bound only, independent of original test expiry.
    WaitDeadline,
    /// Terminal result already delivered.
    Closed,
}
/// Retained original registration, real challenge listener, target MQ cursors,
/// accepted streams and hard timers. No task or implicit Resolver is created.
pub struct Test<'id> {
    registration: Registration<'id>,
    profiles: Profiles,
    port: u16,
    running: Option<Running<'id>>,
}

impl<'id> Test<'id> {
    /// Bind a real listener/socket before registering its actual local endpoint.
    /// Reversal mode uses the same bound TCP/UDP endpoint and sends a nonzero
    /// challenge, which is interpreted as a port by the reversal sender.
    pub async fn start(
        instance: &'id Instance,
        sources: Sources,
        request: Request<'_>,
        limits: Limits,
    ) -> Result<Self, Failure> {
        if request.section.contains(&0) {
            return Err(Fault::InvalidInput.into());
        }
        Running::validate(limits)?;
        let register_len = 27usize
            .checked_add(request.section.len())
            .ok_or(Fault::Overflow)?;
        if register_len > 65535
            || register_len > limits.registration.frame_bytes
            || register_len > limits.registration.source_bytes
        {
            return Err(Fault::TooLarge.into());
        }
        let [nat_source, server_source] =
            EndpointSource::snapshot_all([&sources.nat, &sources.test_server])?;
        let clock = nat_source.clock();
        if !Arc::ptr_eq(&clock, &server_source.clock()) {
            return Err(Fault::InvalidInput.into());
        }
        let server = server_source.fixed_endpoint()?;
        let mut deadline = DeadlineGuard::new(clock, request.bounds)?;
        let local = SocketAddr::from(([0, 0, 0, 0], request.port));
        poll_fn(|cx| deadline.poll(cx)).await?;
        let bound = match request.transport.protocol() {
            PortProtocol::Tcp => sockets::tcp(local).map(Listener::Tcp),
            PortProtocol::Udp => sockets::udp(local).map(Listener::Udp),
        };
        poll_fn(|cx| deadline.poll(cx)).await?;
        let listener = bound?;
        let port = match &listener {
            Listener::Tcp(socket) => socket.local_addr()?.port(),
            Listener::Udp(socket) => socket.local_addr()?.port(),
        };
        let mut storage = [0; 16];
        let mut addresses = AddressWriter::new(&mut storage, request.profiles.request);
        addresses.push(Address::V4 { ip: [0; 4], port })?;
        let flags = nat::ADDRESSES
            | if matches!(request.transport, Transport::Reversal { .. }) {
                nat::REVERSAL
            } else {
                0
            };
        let registration = Registration::new(
            instance,
            nat_source,
            RegistrationRequest {
                flags,
                protocol: request.transport.protocol().number(),
                addresses: addresses.addresses(),
                section: request.section,
            },
            request.profiles,
            Deadlines {
                send_until: request.bounds.expires(),
                first_input_until: None,
                until: request.bounds.expires(),
            },
            limits.registration,
        )?;
        let mut seed = [0; 2];
        gnunet_native::entropy::fill_native(&mut seed)?;
        Ok(Self {
            registration,
            profiles: request.profiles,
            port,
            running: Some(Running::new(
                server,
                deadline,
                request.transport,
                listener,
                u16::from_be_bytes(seed),
                limits,
            )),
        })
    }
    /// Original actual binding port; it is not asserted to be the mapped port.
    pub const fn local_port(&self) -> u16 {
        self.port
    }
    /// Original actual NAT source and address cache, without caller mutation.
    pub fn registration(&self) -> &Registration<'id> {
        &self.registration
    }
    /// Exact original shared clock source, with no new waiter or native IO.
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.registration.clock()
    }
    /// Original explicit native sockaddr producer/consumer profiles.
    pub const fn profiles(&self) -> Profiles {
        self.profiles
    }
    /// Start the official adapter-configured PORT test (PORT0 selects reversal),
    /// freezing NAT/test-server endpoints coherently from one actual config.
    pub async fn from_configuration(
        instance: &'id Instance,
        configuration: &gnunet_config::Configuration,
        resolution: client::resolution::SharedResolution,
        section: &[u8],
        protocol: PortProtocol,
        timeout: Duration,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let port = u16::try_from(configuration.get_number(section, b"PORT")?)
            .map_err(|_| Fault::InvalidInput)?;
        let clock = resolution.clock();
        let bounds = Bounds::after(&*clock, timeout)?;
        let live = client::LiveConfiguration::new(configuration.duplicate()?);
        let sources = Sources {
            nat: EndpointSource::live(live.clone(), b"nat", resolution.clone()),
            test_server: EndpointSource::live(live, b"gnunet-nat-server", resolution),
        };
        let profile = client::native_profile()?;
        let transport = if port == 0 {
            Transport::Reversal { protocol }
        } else if protocol == PortProtocol::Tcp {
            Transport::Tcp
        } else {
            Transport::Udp
        };
        Self::start(
            instance,
            sources,
            Request {
                transport,
                port,
                section,
                profiles: Profiles::same(profile),
                bounds,
            },
            limits,
        )
        .await
    }
    /// Cancel the registration and release all listeners, submissions and timers.
    /// A locally submitted request cannot be retracted on the wire.
    pub fn cancel(&mut self) -> Option<End<'id>> {
        Some(
            self.running
                .take()?
                .finish(Outcome::Cancelled, self.registration.cancel()),
        )
    }
    /// One cancellation-safe original test turn; independent native timeout is
    /// checked/armed before any canonical clock wait and physically closes all
    /// original listeners/MQs before its terminal timeout/failure is returned.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<Result<Progress<'id>, Failure>> {
        let Some(running) = &mut self.running else {
            return Poll::Ready(Ok(Progress::Closed));
        };
        let progress = match running.poll(&mut self.registration, self.port, cx, until) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(progress)) => progress,
            Poll::Ready(Err(error)) => {
                let outcome = if error.downcast_ref() == Some(&BoundsError::Deadline) {
                    Outcome::Timeout
                } else {
                    Outcome::Failed(error)
                };
                Progress::Ended(running.finish(outcome, self.registration.close()))
            }
        };
        if matches!(progress, Progress::Ended(_)) {
            self.running = None;
        }
        Poll::Ready(Ok(progress))
    }
    /// Dropping the wait future retains all actual original partial cursors.
    pub async fn drive(&mut self, until: Option<Instant>) -> Result<Progress<'id>, Failure> {
        poll_fn(|cx| self.poll(cx, until)).await
    }
}
impl Drop for Test<'_> {
    fn drop(&mut self) {
        let _end = self.cancel();
    }
}
