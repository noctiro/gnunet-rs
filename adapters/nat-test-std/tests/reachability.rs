//! Official NAT reachability requests and observations over loopback sockets.

use gnunet_client_host::resolution::{AddressLookup, ResolutionContext, ResolutionTimer};
use gnunet_config::Configuration;
use gnunet_nat_client_host::{Submission, native_profile};
use gnunet_nat_test_host::{
    AddressId, EndpointSource, Failure, Instance, Limits, Observation, Outcome, Profiles, Progress,
    Request, Sources, TargetEnd, Test, Transport,
};
use gnunet_service_runtime::{
    clock::{Bounds, ClockSample, ClockSubscription, Deadline, RuntimeClock, SystemClock},
    connection::ConnectionLease,
};
use gnunet_wire::official::nat::{self, Address, RawAddress, TestRequest};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SECTION: &[u8] = b"nat-test-fixture";
const TEST_BOUND: Duration = Duration::from_secs(10);
const NAT: &[u8] = b"nat";
const TEST_SERVER: &[u8] = b"gnunet-nat-server";

struct LoopbackResolution {
    clock: Arc<TrackedClock>,
    retry_seen: AtomicBool,
}

impl LoopbackResolution {
    fn new() -> Self {
        Self {
            clock: Arc::new(TrackedClock::default()),
            retry_seen: AtomicBool::new(false),
        }
    }
}

#[derive(Default)]
struct TrackedClock {
    slots: Arc<()>,
    fail_sampling: AtomicBool,
}

impl TrackedClock {
    fn subscriptions(&self) -> usize {
        Arc::strong_count(&self.slots) - 1
    }
}

impl RuntimeClock for TrackedClock {
    fn sample(&self) -> Result<ClockSample, gnunet_types::Error> {
        if self.fail_sampling.load(Ordering::Relaxed) {
            Err(gnunet_types::Error::Deadline)
        } else {
            SystemClock.sample()
        }
    }
    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, gnunet_types::Error> {
        Ok(Box::new(TrackedSubscription {
            _slot: self.slots.clone(),
            system: SystemClock.subscribe()?,
        }))
    }
}

struct TrackedSubscription {
    _slot: Arc<()>,
    system: Box<dyn ClockSubscription>,
}

impl ClockSubscription for TrackedSubscription {
    fn poll_changed(
        &mut self,
        cx: &mut Context<'_>,
        observed: u64,
    ) -> Poll<Result<ClockSample, gnunet_types::Error>> {
        self.system.poll_changed(cx, observed)
    }
}

impl ResolutionContext for LoopbackResolution {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }

    fn lookup(&self, hostname: &[u8], _: Duration) -> io::Result<Option<Box<dyn AddressLookup>>> {
        if hostname != b"127.0.0.1" {
            return Err(io::Error::other("fixture only resolves numeric loopback"));
        }
        Ok(Some(Box::new(Lookup::Fresh)))
    }

    fn timer(&self, delay: Duration) -> io::Result<ResolutionTimer> {
        let timer = Deadline::after(self.clock.clone(), delay).map_err(io::Error::other)?;
        let first_retry = delay.is_zero();
        if first_retry {
            self.retry_seen.store(true, Ordering::Relaxed);
        }
        Ok(Box::pin(async move {
            // The first CLIENT retry is immediate. Give the fixture a turn to
            // start listening before the retry can open another socket.
            if first_retry {
                tokio::task::yield_now().await;
            }
            timer.await.map_err(io::Error::other)
        }))
    }
}

enum Lookup {
    Fresh,
    Offered,
    Acknowledged,
}

struct Lease;
impl ConnectionLease for Lease {}

impl AddressLookup for Lookup {
    fn poll_next(&mut self, _: &mut Context<'_>) -> Poll<io::Result<Option<IpAddr>>> {
        Poll::Ready(match self {
            Self::Fresh => {
                *self = Self::Offered;
                Ok(Some(LOOPBACK.into()))
            }
            Self::Offered => Err(io::Error::other("numeric address was not acknowledged")),
            Self::Acknowledged => Ok(None),
        })
    }

    fn address_effect_done(&mut self) -> io::Result<()> {
        if !matches!(self, Self::Offered) {
            return Err(io::Error::other("no numeric address to acknowledge"));
        }
        *self = Self::Acknowledged;
        Ok(())
    }

    fn connected(self: Box<Self>) -> io::Result<Box<dyn ConnectionLease>> {
        if !matches!(*self, Self::Acknowledged) {
            return Err(io::Error::other("connection has no acknowledged address"));
        }
        Ok(Box::new(Lease))
    }
}

fn configure(config: &mut Configuration, section: &[u8], port: u16) -> Result<(), Failure> {
    config.set_value(section, b"HOSTNAME", Some(b"127.0.0.1"))?;
    config.set_value(section, b"PORT", Some(port.to_string().as_bytes()))?;
    Ok(())
}

fn sources(
    resolution: &Arc<LoopbackResolution>,
    nat_port: u16,
    server_port: Option<u16>,
) -> Result<Sources, Failure> {
    let mut config = Configuration::default();
    configure(&mut config, NAT, nat_port)?;
    if let Some(port) = server_port {
        configure(&mut config, TEST_SERVER, port)?;
    }
    Ok(Sources {
        nat: EndpointSource::configuration(config.duplicate()?, NAT, resolution.clone()),
        test_server: EndpointSource::configuration(config, TEST_SERVER, resolution.clone()),
    })
}

fn request(
    clock: &dyn RuntimeClock,
    transport: Transport,
    port: u16,
) -> Result<Request<'static>, Failure> {
    Ok(Request {
        transport,
        port,
        section: SECTION,
        profiles: Profiles::same(native_profile()?),
        bounds: Bounds::after(clock, TEST_BOUND)?,
    })
}

fn activity(progress: Progress<'_>) -> Result<(), Failure> {
    match progress {
        Progress::Activity => Ok(()),
        other => Err(format!("expected nonterminal activity, got {other:?}").into()),
    }
}

enum AddressChange {
    Add = 1,
    Remove = 0,
}

struct Fixture<'id> {
    test: Test<'id>,
    nat: TcpStream,
    resolution: Arc<LoopbackResolution>,
}

impl<'id> Fixture<'id> {
    async fn start(
        instance: &'id Instance,
        server_port: u16,
        transport: Transport,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let listener = TcpListener::bind((LOOPBACK, 0)).await?;
        let resolution = Arc::new(LoopbackResolution::new());
        let request = request(&*resolution.clock, transport, 0)?;
        let mut test = Test::start(
            instance,
            sources(
                &resolution,
                listener.local_addr()?.port(),
                Some(server_port),
            )?,
            request,
            limits,
        )
        .await?;

        let bytes = loop {
            if let Submission::Written { bytes } = test.registration().registered_submission() {
                break bytes;
            }
            activity(test.drive(None).await?)?;
        };
        let (mut nat, _) = listener.accept().await?;
        let mut packet = vec![0; bytes];
        nat.read_exact(&mut packet).await?;
        let nat::Request::Register {
            flags,
            protocol,
            addresses,
            section,
        } = nat::Request::decode(&packet, request.profiles.request)?
        else {
            return Err("expected an official NAT_REGISTER".into());
        };
        let reversal_flag = if matches!(transport, Transport::Reversal { .. }) {
            nat::REVERSAL
        } else {
            0
        };
        assert_eq!(
            flags,
            nat::ADDRESSES | reversal_flag,
            "registration notification flags"
        );
        assert_eq!(
            protocol,
            transport.protocol().number(),
            "registration IP protocol"
        );
        assert_eq!(section.strip_suffix(&[0]), Some(SECTION));
        assert_eq!(addresses.len(), 1, "one challenge socket binding");
        assert_eq!(
            addresses.iter().next().map(RawAddress::address),
            Some(Address::V4 {
                ip: [0; 4],
                port: test.local_port(),
            }),
            "registration carries the actual bound port"
        );
        Ok(Self {
            test,
            nat,
            resolution,
        })
    }

    fn local_addr(&self) -> SocketAddr {
        (LOOPBACK, self.test.local_port()).into()
    }

    async fn notify(&mut self, change: AddressChange) -> Result<(), Failure> {
        let profile = self.test.profiles().response;
        let mut sockaddr = [0; 16];
        let len = Address::V4 {
            ip: LOOPBACK.octets(),
            port: self.test.local_port(),
        }
        .encode(profile, &mut sockaddr)?;
        let response = nat::Response::AddressChange {
            add_remove: change as i32,
            class: nat::AddressClass::LOOPBACK,
            address: RawAddress::decode(&sockaddr[..len], profile)?,
        };
        let mut frame = [0; 28];
        let len = response.encode(profile, &mut frame)?;
        self.nat.write_all(&frame[..len]).await?;
        Ok(())
    }

    async fn wait_for_retry(&mut self) -> Result<(), Failure> {
        poll_fn(|cx| {
            if let Poll::Ready(progress) = self.test.poll(cx, None) {
                activity(progress?)?;
                cx.waker().wake_by_ref();
            }
            if self.resolution.retry_seen.load(Ordering::Relaxed) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await
    }

    async fn written(&mut self) -> Result<(u64, AddressId<'id>), Failure> {
        loop {
            let progress = self.test.drive(None).await?;
            if let Progress::RequestWritten { target, address } = progress {
                return Ok((target, address));
            }
            activity(progress)?;
        }
    }

    async fn observed(&mut self) -> Result<(Observation<'id>, Vec<TargetEnd<'id>>), Failure> {
        loop {
            match self.test.drive(None).await? {
                Progress::Ended(end) => {
                    return match end.outcome {
                        Outcome::Received(observation) => Ok((observation, end.targets)),
                        outcome => {
                            Err(format!("expected a matching challenge, got {outcome:?}").into())
                        }
                    };
                }
                progress => activity(progress)?,
            }
        }
    }
}

async fn test_request(
    listener: &TcpListener,
    to: SocketAddr,
    transport: Transport,
) -> Result<TestRequest, Failure> {
    let (mut stream, _) = listener.accept().await?;
    let mut bytes = [0; TestRequest::LEN];
    stream.read_exact(&mut bytes).await?;
    let request = TestRequest::decode(&bytes)?;
    assert_eq!(request.destination, LOOPBACK.octets());
    assert_eq!(
        request.port,
        if matches!(transport, Transport::Reversal { .. }) {
            0
        } else {
            to.port()
        }
    );
    assert_eq!(
        request.is_tcp,
        i32::from(transport.protocol() == gnunet_nat::PortProtocol::Tcp),
        "challenge transport selector"
    );
    assert_ne!(request.data, [0; 2], "a target has a nonzero challenge");
    assert_eq!(
        stream.read(&mut [0; 1]).await?,
        0,
        "the sender closes the physical connection after one frame"
    );
    Ok(request)
}

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(TEST_BOUND, test).await? })
}

#[test]
fn retries_the_same_target_while_receiving_unrelated_udp() -> Result<(), Failure> {
    run(async {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        let bind = SocketAddr::from((LOOPBACK, 0));
        socket.bind(&bind.into())?;
        let server_port = socket
            .local_addr()?
            .as_socket()
            .ok_or("test-server did not bind an IP address")?
            .port();
        let instance = Instance::new();
        let mut fixture =
            Fixture::start(&instance, server_port, Transport::Udp, Limits::default()).await?;
        fixture.notify(AddressChange::Add).await?;
        fixture.wait_for_retry().await?;
        socket.listen(8)?;
        socket.set_nonblocking(true)?;
        let server = TcpListener::from_std(socket.into())?;

        let sender = UdpSocket::bind((LOOPBACK, 0)).await?;
        let to = fixture.local_addr();
        for _ in 0..32 {
            assert_eq!(sender.send_to(&[0; 2], to).await?, 2);
            assert_eq!(sender.send_to(&[0; 64], to).await?, 64);
        }
        let (target, address) = fixture.written().await?;
        let request = test_request(&server, to, Transport::Udp).await?;
        assert_eq!(sender.send_to(&request.data, to).await?, request.data.len());
        let (observed, receipts) = fixture.observed().await?;
        assert_eq!(observed.target(), target);
        assert_eq!(observed.address(), address);
        assert_eq!(observed.transport(), Transport::Udp);
        assert_eq!(observed.remote(), sender.local_addr()?);
        assert_eq!(receipts.len(), 1, "retry retains the original target");
        let receipt = &receipts[0];
        assert_eq!(receipt.target, target);
        assert_eq!(receipt.bytes, TestRequest::LEN);
        assert!(receipt.written && !receipt.retired);
        assert_eq!(
            server.into_std()?.accept().err().map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock),
            "only one physical submission connected to the server"
        );
        Ok(())
    })
}

#[test]
fn removed_address_cannot_authorize_a_late_challenge() -> Result<(), Failure> {
    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let instance = Instance::new();
        let mut fixture = Fixture::start(
            &instance,
            server.local_addr()?.port(),
            Transport::Udp,
            Limits::default(),
        )
        .await?;
        let to = fixture.local_addr();
        fixture.notify(AddressChange::Add).await?;
        let (old_target, old_address) = fixture.written().await?;
        let old_request = test_request(&server, to, Transport::Udp).await?;

        fixture.notify(AddressChange::Remove).await?;
        while fixture.test.registration().address(old_address).is_ok() {
            activity(fixture.test.drive(None).await?)?;
        }
        let sender = UdpSocket::bind((LOOPBACK, 0)).await?;
        assert_eq!(sender.send_to(&old_request.data, to).await?, 2);
        activity(fixture.test.drive(None).await?)?;

        fixture.notify(AddressChange::Add).await?;
        let (target, address) = fixture.written().await?;
        let request = test_request(&server, to, Transport::Udp).await?;
        assert_ne!(
            request.data, old_request.data,
            "retired nonce is not reused"
        );
        assert_ne!(address, old_address, "an add has fresh address identity");
        assert_eq!(sender.send_to(&request.data, to).await?, 2);
        let (observed, receipts) = fixture.observed().await?;
        assert_eq!(observed.target(), target);
        assert_eq!(observed.address(), address);
        let [old, current] = receipts.as_slice() else {
            return Err("expected two retained target receipts".into());
        };
        assert_eq!(old.target, old_target);
        assert!(old.written && old.retired);
        assert_eq!(current.target, target);
        assert!(current.written && !current.retired);
        Ok(())
    })
}

#[test]
fn tcp_challenge_waits_for_an_incoming_slot() -> Result<(), Failure> {
    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let instance = Instance::new();
        let limits = Limits {
            incoming: 1,
            network_events: 2,
            ..Limits::default()
        };
        let mut fixture = Fixture::start(
            &instance,
            server.local_addr()?.port(),
            Transport::Tcp,
            limits,
        )
        .await?;
        let to = fixture.local_addr();
        fixture.notify(AddressChange::Add).await?;
        let (target, _) = fixture.written().await?;
        let request = test_request(&server, to, Transport::Tcp).await?;

        let mut partial = TcpStream::connect(to).await?;
        activity(fixture.test.drive(None).await?)?;
        partial.write_all(&[0]).await?;
        activity(fixture.test.drive(None).await?)?;

        let mut next = TcpStream::connect(to).await?;
        next.write_all(&request.data).await?;
        let until = tokio::time::Instant::now() + Duration::from_millis(50);
        assert!(
            matches!(
                fixture.test.drive(Some(until)).await?,
                Progress::WaitDeadline
            ),
            "a full receive table must leave the next connection queued"
        );
        partial.shutdown().await?;

        let (observed, _) = fixture.observed().await?;
        assert_eq!(observed.target(), target);
        assert_eq!(observed.remote(), next.local_addr()?);
        Ok(())
    })
}

#[test]
fn missing_test_server_is_rejected_before_socket_binding() -> Result<(), Failure> {
    run(async {
        let listener = TcpListener::bind((LOOPBACK, 0)).await?;
        let occupied = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let instance = Instance::new();
        let resolution = Arc::new(LoopbackResolution::new());
        let Err(error) = Test::start(
            &instance,
            sources(&resolution, listener.local_addr()?.port(), None)?,
            request(
                &*resolution.clock,
                Transport::Udp,
                occupied.local_addr()?.port(),
            )?,
            Limits::default(),
        )
        .await
        else {
            return Err("reachability accepted a missing test-server endpoint".into());
        };
        assert!(
            matches!(
                error.downcast_ref::<gnunet_client_host::ConnectError>(),
                Some(gnunet_client_host::ConnectError::Configuration(
                    gnunet_config::Error::InvalidValue
                ))
            ),
            "invalid endpoint must take precedence over a bind error: {error}"
        );
        Ok(())
    })
}

#[path = "reachability/lifecycle.rs"]
mod lifecycle;
