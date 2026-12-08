//! Native node startup and retirement over private IPC and a loopback listener.
#![cfg(unix)]

use gnunet_config::Configuration;
use gnunet_hello::{Hello, Limits, SignatureProfile};
use gnunet_node_host::{
    CommunicatorSelection, Exit, FailureCause, IpBindings, IpListenerSelection, MachineInputs,
    Node, Paths, Ready, Settings, TcpSelection, Timing,
};
use gnunet_service_runtime::clock::SystemClock;
use gnunet_wire::official::cadet::{Request as CadetRequest, Response as CadetResponse};
use gnunet_wire::official::dht::ipc as dht;
use gnunet_wire::official::nse;
use gnunet_wire::official::pils::PeerUpdate;
use std::{
    error::Error,
    fs::{self, DirBuilder},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::unix::fs::{DirBuilderExt, FileTypeExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::oneshot,
    time,
};

#[path = "foreground/bootstrap.rs"]
mod bootstrap;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const STARTUP_BUDGET: Duration = Duration::from_secs(30);

#[test]
fn separate_directory_policy_checks_original_directories() -> TestResult {
    let scratch = Scratch::create()?;
    let state = scratch.0.join("state");
    let ipc = state.join("ipc");
    DirBuilder::new().mode(0o700).create(&state)?;
    DirBuilder::new().mode(0o700).create(&ipc)?;
    let alias = scratch.0.join("alias");
    std::os::unix::fs::symlink(&scratch.0, &alias)?;

    let mut settings = scratch.settings(None)?;
    settings.paths = Paths {
        state: state.clone(),
        ipc: alias.join("state"),
    };
    let embedded = Node::new(settings)?;
    let error = embedded
        .require_separate_directories()
        .err()
        .ok_or("desktop accepted two names of the same directory")?;
    if error.kind() != io::ErrorKind::InvalidInput {
        return Err(error.into());
    }

    let mut settings = scratch.settings(None)?;
    settings.paths = Paths { state, ipc };
    Node::new(settings)?.require_separate_directories()?;
    Ok(())
}

#[test]
fn refuses_transport_identity_override_against_default_pils() -> TestResult {
    let scratch = Scratch::create()?;
    scratch.node_with(None, |config| {
        config.set_value(b"transport-rust", b"PILS_PROFILE", Some(b"reference029"))?;
        Ok(())
    })?;
    let result = scratch.node_with(None, |config| {
        config.set_value(b"transport-rust", b"PILS_PROFILE", Some(b"deterministic"))?;
        Ok(())
    });
    if result.is_ok() {
        return Err("accepted a TRANSPORT identity inconsistent with the PILS default".into());
    }
    Ok(())
}

struct Scratch(PathBuf);

impl Scratch {
    fn create() -> io::Result<Self> {
        let mut nonce = [0; 8];
        gnunet_native::entropy::fill(&mut nonce)?;
        let base = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = base.join(format!("gn-node-{:016x}", u64::from_ne_bytes(nonce)));
        DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }

    fn node(&self, profile: Option<&[u8]>) -> Result<Node, Box<dyn Error>> {
        self.node_with(profile, |_| Ok(()))
    }

    fn node_with(
        &self,
        profile: Option<&[u8]>,
        configure: impl FnOnce(&mut Configuration) -> TestResult,
    ) -> TestResult<Node> {
        let mut settings = self.settings(profile)?;
        configure(&mut settings.config)?;
        Node::new(settings)
    }

    fn settings(&self, profile: Option<&[u8]>) -> TestResult<Settings> {
        let mut config = Configuration::default();
        config.set_value(b"pils", b"PROFILE", profile)?;
        config.set_value(b"nat", b"ENABLE_UPNP", Some(b"NO"))?;
        config.set_value(b"nat", b"USE_STUN", Some(b"NO"))?;
        config.set_number(b"nse", b"WORKBITS", 0)?;
        config.set_value(b"communicator-udp", b"DISABLE_BROADCAST", Some(b"YES"))?;
        Ok(Settings {
            config,
            bootstrap_data_dir: None,
            paths: Paths {
                state: self.0.clone(),
                ipc: self.0.clone(),
            },
            communicators: CommunicatorSelection {
                tcp: TcpSelection::Explicit(IpBindings::try_from(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    0,
                )))?),
                udp: IpListenerSelection::Explicit(IpBindings::new(
                    Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                    None,
                )?),
                ..Default::default()
            },
            vpn: None,
            socket_policy: Default::default(),
            resolver: gnunet_node_host::ResolverInputs::Datagram(MachineInputs::default()),
            nat_reversal: Default::default(),
            timing: Timing::start(STARTUP_BUDGET, Duration::from_secs(1))?,
        })
    }

    fn require_retired(&self, exit: Exit) -> TestResult {
        if !matches!(exit, Exit::AfterReady(_)) || !self.0.join("peer.key").is_file() {
            return Err("normal node did not establish its original peer identity".into());
        }
        for name in [
            "resolver",
            "namecache",
            "revocation",
            "gns",
            "pils",
            "transport",
            "peerstore",
            "core",
            "nat",
            "nse",
            "dht",
            "cadet",
            "setu",
        ] {
            if self.0.join(name).try_exists()? {
                return Err(format!("{name} IPC survived node retirement").into());
            }
        }
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn requested_stop_precedes_startup() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::create()?;
    let exit = scratch
        .node(None)?
        .run(
            Arc::new(SystemClock),
            Default::default(),
            std::future::ready(Ok(())),
            |_| Err(io::Error::other("readiness ran after stop")),
        )
        .await?;
    if !matches!(exit, Exit::BeforeReady) || scratch.0.read_dir()?.next().is_some() {
        return Err("stop opened a node resource".into());
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn expired_startup_budget_opens_no_service_resources() -> TestResult {
    let scratch = Scratch::create()?;
    let mut settings = scratch.settings(None)?;
    settings.timing = Timing::start(Duration::from_millis(1), Duration::from_secs(1))?;
    while let Some(remaining) = settings.timing.startup_remaining() {
        std::thread::sleep(remaining);
    }
    let failure = Node::new(settings)?
        .run(
            Arc::new(SystemClock),
            Default::default(),
            std::future::pending(),
            |_| Err(io::Error::other("readiness ran after the startup deadline")),
        )
        .await
        .err()
        .ok_or("node started with an expired budget")?;
    if !matches!(failure.cause, FailureCause::Deadline) || scratch.0.read_dir()?.next().is_some() {
        return Err("node opened a resource after its startup budget elapsed".into());
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn official_services_start_and_retire_in_one_host() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::create()?;
    let (stop, stopped) = oneshot::channel();
    let exit = scratch
        .node(None)?
        .run(
            Arc::new(SystemClock),
            Default::default(),
            async { stopped.await.map_err(io::Error::other) },
            |ready| {
                loopback_endpoints(ready)?;
                if !ready.quic_addresses.is_empty()
                    || !ready.http3_addresses.is_empty()
                    || ready.unix_mtu.is_some()
                {
                    return Err(io::Error::other("an unconfigured communicator started"));
                }
                stop.send(()).map_err(|()| io::ErrorKind::BrokenPipe.into())
            },
        )
        .await?;
    scratch.require_retired(exit)
}

#[tokio::test(flavor = "current_thread")]
async fn configured_tcp_and_udp_each_start_without_an_explicit_bind() -> TestResult {
    for (tcp, ipv6, bind, value) in [
        (true, false, "BINDTO", "localhost:0"),
        (true, true, "BINDTO", "[::1]:0"),
        (false, false, "BINDTO", "127.0.0.1:0"),
        (false, true, "BINDTO6", "[::1]:0"),
    ] {
        let scratch = Scratch::create()?;
        let mut settings = scratch.settings(None)?;
        settings.communicators = CommunicatorSelection::default();
        let section = if tcp {
            b"communicator-tcp"
        } else {
            b"communicator-udp"
        };
        settings
            .config
            .set_value(section, bind.as_bytes(), Some(value.as_bytes()))?;
        if tcp && !ipv6 {
            settings
                .config
                .set_value(section, b"DISABLE_V6", Some(b"YES"))?;
        }
        let (stop, stopped) = oneshot::channel();
        let exit = Node::new(settings)?
            .run(
                Arc::new(SystemClock),
                Default::default(),
                async { stopped.await.map_err(io::Error::other) },
                |ready| {
                    let (active, inactive) = if tcp {
                        (&ready.tcp_addresses, &ready.udp_addresses)
                    } else {
                        (&ready.udp_addresses, &ready.tcp_addresses)
                    };
                    match active.as_slice() {
                        [bound]
                            if inactive.is_empty()
                                && bound.is_ipv6() == ipv6
                                && bound.ip().is_loopback()
                                && bound.port() != 0 => {}
                        _ => {
                            return Err(io::Error::other(
                                "configured communicator did not own its listener",
                            ));
                        }
                    }
                    stop.send(()).map_err(|()| io::ErrorKind::BrokenPipe.into())
                },
            )
            .await?;
        scratch.require_retired(exit)?;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn application_ipc_and_unix_datagrams_share_node_lifecycle() -> TestResult {
    let scratch = Scratch::create()?;
    let datagram = scratch.0.join("datagram");
    let node = scratch.node_with(None, |config| {
        config.set_value(
            b"communicator-unix",
            b"UNIXPATH",
            Some(datagram.as_os_str().as_encoded_bytes()),
        )?;
        Ok(())
    })?;
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let use_services = async {
        started.await?;
        let result = time::timeout(Duration::from_secs(7), async {
            if !fs::symlink_metadata(&datagram)?.file_type().is_socket() {
                return Err("UNIX readiness did not identify the bound socket".into());
            }
            let mut estimator = UnixStream::connect(scratch.0.join("nse")).await?;
            let mut start = [0; nse::START_LEN];
            nse::encode_start(&mut start)?;
            estimator.write_all(&start).await?;
            let mut estimate = [0; nse::ESTIMATE_LEN];
            estimator.read_exact(&mut estimate).await?;
            let estimate = nse::Estimate::decode(&estimate)?;
            if !estimate.log2_size.value().is_finite() {
                return Err("NSE did not provide an initial estimate".into());
            }

            let mut discovery = UnixStream::connect(scratch.0.join("dht")).await?;
            let mut header = [0; 4];
            dht::encode_hello(None, true, &mut header)?;
            discovery.write_all(&header).await?;
            discovery.read_exact(&mut header).await?;
            let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if size < header.len() {
                return Err("DHT returned an invalid frame size".into());
            }
            let mut reply = vec![0; size];
            reply[..4].copy_from_slice(&header);
            discovery.read_exact(&mut reply[4..]).await?;
            if !matches!(dht::Request::decode(&reply)?, dht::Request::HelloUrl(_)) {
                return Err("DHT did not complete the original IPC request".into());
            }

            let mut stream = UnixStream::connect(scratch.0.join("cadet")).await?;
            CadetRequest::ListPeers.encode(&mut header)?;
            stream.write_all(&header).await?;
            stream.read_exact(&mut header).await?;
            if CadetResponse::decode(&header)? != CadetResponse::PeersEnd {
                return Err("CADET did not complete the original IPC request".into());
            }
            Ok::<_, Box<dyn Error>>(())
        })
        .await;
        let _requested = stop.send(());
        result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "node IPC did not respond"))?
    };
    let run = node.run(
        Arc::new(SystemClock),
        Default::default(),
        async { stopped.await.map_err(io::Error::other) },
        |original| {
            if original.unix_mtu.is_none() {
                return Err(io::Error::other("configured UNIX communicator has no MTU"));
            }
            ready
                .send(())
                .map_err(|()| io::ErrorKind::BrokenPipe.into())
        },
    );
    let (services, exit) = tokio::join!(biased; use_services, run);
    scratch.require_retired(exit?)?;
    services?;
    if datagram.try_exists()? {
        return Err("UNIX datagram survived node retirement".into());
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn address_derived_profile_publishes_tcp_and_udp_then_retires() -> TestResult {
    let scratch = Scratch::create()?;
    let endpoint = scratch.0.join("pils");
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let observing = async {
        let publication = async {
            let capture_initial = async {
                time::timeout(STARTUP_BUDGET, connect_initial_pils(&endpoint))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "no initial PILS identity")
                    })?
            };
            let ((mut pils, initial), (peer, [tcp, udp])) =
                tokio::try_join!(capture_initial, async {
                    Ok::<_, Box<dyn Error>>(started.await?)
                })?;
            if initial.peer != peer || !initial.addresses.is_empty() {
                return Err(
                    "local readiness did not precede the first address-derived identity".into(),
                );
            }
            let tcp = format!("tcp://{tcp}");
            let udp = format!("udp://{udp}");
            let replacement = time::timeout(Duration::from_secs(12), async {
                loop {
                    let update = read_pils_announcement(&mut pils).await?;
                    if update.peer != peer && update.has_address(&tcp) && update.has_address(&udp) {
                        return Ok::<_, Box<dyn Error>>(update.peer);
                    }
                }
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PILS did not publish both local communicators",
                )
            })??;
            // Wait past another publication interval. Reopening TCP's
            // communicator connection would withdraw then publish its address.
            let unstable = time::timeout(Duration::from_millis(3250), async {
                loop {
                    let update = read_pils_announcement(&mut pils).await?;
                    if update.peer != replacement
                        || !update.has_address(&tcp)
                        || !update.has_address(&udp)
                    {
                        return Err::<(), Box<dyn Error>>(
                            "the embedded identity lost an original communicator address".into(),
                        );
                    }
                }
            })
            .await;
            match unstable {
                Ok(result) => result,
                Err(_) => Ok(()),
            }
        }
        .await;
        let _sent = stop.send(());
        publication
    };
    let driving = Box::pin(scratch.node(Some(b"reference-deterministic"))?.run(
        Arc::new(SystemClock),
        Default::default(),
        async { stopped.await.map_err(io::Error::other) },
        |original| {
            ready
                .send((original.peer, loopback_endpoints(original)?))
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        },
    ));
    let (publication, exit) = tokio::join!(biased; observing, driving);
    let exit = exit?;
    publication?;
    scratch.require_retired(exit)
}

#[tokio::test(flavor = "current_thread")]
async fn quic_and_http3_publish_with_outbound_only_tcp() -> TestResult {
    let scratch = Scratch::create()?;
    let mut settings = scratch.settings(Some(b"reference-deterministic"))?;
    // Use the same portable loopback address with two ports rather than
    // assuming the host also configured another address in 127.0.0.0/8.
    let raw_reserved = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let http3_reserved = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let fixed = [raw_reserved.local_addr()?, http3_reserved.local_addr()?];
    let ipv4: SocketAddr = "127.0.0.1:0".parse()?;
    let ipv6: SocketAddr = "[::1]:0".parse()?;
    settings.communicators = CommunicatorSelection {
        tcp: TcpSelection::OutboundOnly,
        udp: IpListenerSelection::Disabled,
        quic: IpListenerSelection::Explicit(
            gnunet_node_host::QuicBindings::try_from_addresses([fixed[0], ipv4, ipv6])?
                .with_dial_source(ipv4)?,
        ),
        ..Default::default()
    };
    settings
        .config
        .set_value(b"communicator-quic", b"BINDTO", Some(b"overridden"))?;
    settings.config.set_value(
        b"communicator-http3-rust",
        b"BINDTO4",
        Some(format!("{}, {ipv4}", fixed[1]).as_bytes()),
    )?;
    settings.config.set_value(
        b"communicator-http3-rust",
        b"BINDTO6",
        Some(ipv6.to_string().as_bytes()),
    )?;
    settings.config.set_value(
        b"communicator-http3-rust",
        b"DIALFROM4",
        Some(ipv4.to_string().as_bytes()),
    )?;
    let node = Node::new(settings)?;
    let endpoint = scratch.0.join("pils");
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let (network, changes) = gnunet_node_host::network_changes();
    let observe = async {
        let (initial_peer, profiles): (_, [[SocketAddr; 3]; 2]) = started.await?;
        let result = time::timeout(Duration::from_secs(12), async {
            network.notify();
            let mut pils = UnixStream::connect(&endpoint).await?;
            let mut expected: Vec<_> = ["quic", "http3"]
                .into_iter()
                .zip(profiles)
                .flat_map(|(name, endpoints)| {
                    endpoints.map(|address| format!("{name}://{address}"))
                })
                .map(String::into_bytes)
                .collect();
            expected.sort_unstable();
            loop {
                let update = read_pils_announcement(&mut pils).await?;
                let mut published: Vec<_> = update
                    .uris()
                    .filter(|uri| uri.starts_with(b"quic://") || uri.starts_with(b"http3://"))
                    .collect();
                if published.len() >= expected.len() && update.peer != initial_peer {
                    published.sort_unstable();
                    if published.into_iter().ne(expected.iter().map(Vec::as_slice)) {
                        return Err("PILS published different QUIC or HTTP/3 endpoints".into());
                    }
                    return Ok::<_, Box<dyn Error>>(profiles);
                }
            }
        })
        .await;
        let _sent = stop.send(());
        result?
    };
    drop((raw_reserved, http3_reserved));
    let run = node.run(
        Arc::new(SystemClock),
        changes,
        async { stopped.await.map_err(io::Error::other) },
        |original| {
            if !original.tcp_addresses.is_empty() || !original.udp_addresses.is_empty() {
                return Err(io::Error::other("unexpected TCP or UDP listener"));
            }
            let bound = |addresses: &[SocketAddr], fixed: SocketAddr| match addresses {
                [first, other_v4, other_v6]
                    if *first == fixed
                        && other_v4.ip() == ipv4.ip()
                        && other_v4.port() != 0
                        && *other_v4 != fixed
                        && other_v6.ip() == ipv6.ip()
                        && other_v6.port() != 0 =>
                {
                    Ok([*first, *other_v4, *other_v6])
                }
                _ => Err(io::Error::other(
                    "QUIC profile did not report every original binding",
                )),
            };
            let profiles = [
                bound(&original.quic_addresses, fixed[0])?,
                bound(&original.http3_addresses, fixed[1])?,
            ];
            ready
                .send((original.peer, profiles))
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        },
    );
    let (addresses, exit) = tokio::join!(biased; observe, run);
    scratch.require_retired(exit?)?;
    let _rebound = addresses?
        .into_iter()
        .flatten()
        .map(UdpSocket::bind)
        .collect::<io::Result<Vec<_>>>()?;
    Ok(())
}

fn loopback_endpoints(ready: &Ready) -> io::Result<[SocketAddr; 2]> {
    match (
        ready.tcp_addresses.as_slice(),
        ready.udp_addresses.as_slice(),
    ) {
        ([tcp], [udp])
            if [tcp, udp]
                .iter()
                .all(|address| address.ip().is_loopback() && address.port() != 0) =>
        {
            Ok([*tcp, *udp])
        }
        _ => Err(io::Error::other(
            "missing original loopback communicator socket",
        )),
    }
}

struct PilsAnnouncement {
    peer: [u8; 32],
    addresses: Vec<u8>,
}

impl PilsAnnouncement {
    fn uris(&self) -> impl Iterator<Item = &[u8]> {
        self.addresses.split(|byte| *byte == 0)
    }

    fn has_address(&self, uri: &str) -> bool {
        self.uris().any(|part| part == uri.as_bytes())
    }
}

async fn connect_initial_pils(path: &Path) -> TestResult<(UnixStream, PilsAnnouncement)> {
    let mut stream = loop {
        match UnixStream::connect(path).await {
            Ok(stream) => break stream,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                time::sleep(Duration::from_millis(5)).await;
            }
            Err(error) => return Err(error.into()),
        }
    };
    let initial = read_pils_announcement(&mut stream).await?;
    Ok((stream, initial))
}

async fn read_pils_announcement(stream: &mut UnixStream) -> TestResult<PilsAnnouncement> {
    let mut addresses = Vec::new();
    let hello = read_pils_hello(stream, &mut addresses).await?;
    Ok(PilsAnnouncement {
        peer: *hello.peer().as_bytes(),
        addresses: hello.address_bytes().to_vec(),
    })
}

async fn read_pils_hello<'addresses>(
    stream: &mut UnixStream,
    addresses: &'addresses mut Vec<u8>,
) -> TestResult<Hello<'addresses>> {
    const PROFILE: SignatureProfile = SignatureProfile::DeterministicPidDerivation;
    let frame = read_frame(stream).await?;
    let update = PeerUpdate::decode(&frame)?;
    addresses.resize(update.block.len(), 0);
    let hello = Hello::parse_block(
        update.block,
        addresses,
        Limits {
            maximum_input_bytes: usize::from(u16::MAX),
            maximum_address_bytes: 4096,
            maximum_addresses: 64,
        },
    )?;
    hello.verify_signature(PROFILE)?;
    if update.hash != hello.address_hash(PROFILE) {
        return Err("PILS announced a different address hash".into());
    }
    Ok(hello)
}

async fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if length < header.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut frame = vec![0; length];
    frame[..header.len()].copy_from_slice(&header);
    stream.read_exact(&mut frame[header.len()..]).await?;
    Ok(frame)
}
