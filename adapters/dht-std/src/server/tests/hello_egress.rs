//! Private CORE/PILS wire endpoints with the real DHT host and queue.
use super::*;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hello::{BLOCK_HEADER_LEN, HelloBuilder};
use gnunet_pils::client::Identity;
use gnunet_wire::official::{
    MessageHeader,
    core::{PeerClass, PeerId, Request, Response},
    pils::{PEER_UPDATE_PREFIX, PeerUpdate},
};

fn announcement(
    key: &EddsaPrivateKey,
    limits: Limits,
    expiration: AbsoluteTime,
    addresses: &[&[u8]],
) -> TestResult<(Vec<u8>, Vec<u8>)> {
    let profile = limits.pils_profile.hello();
    let mut storage = [0; 256];
    let mut builder = HelloBuilder::new(&mut storage, limits.hello);
    for address in addresses {
        builder.add_address(address)?;
    }
    let hello = builder.sign(key, expiration, profile)?;
    let mut dht = vec![0; hello.dht_message_len()?];
    hello.encode_dht_message(&mut dht)?;
    // Model a valid PILS input with arbitrary input address ordering.
    let mut block = vec![0; hello.block_len()?];
    hello.encode_block(&mut block)?;
    block.truncate(BLOCK_HEADER_LEN);
    for address in addresses {
        block.extend_from_slice(address);
        block.push(0);
    }
    let mut frame = vec![0; PEER_UPDATE_PREFIX + block.len()];
    PeerUpdate {
        hash: hello.address_hash(profile),
        block: &block,
    }
    .encode(&mut frame)?;
    Ok((frame, dht))
}

#[test]
fn manual_hello_bootstraps_when_automatic_discovery_is_disabled() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(5), async {
                let mut instances = Instances::default();
                let mut server = model_server(&mut instances, None)?;
                let endpoint = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let address = format!("ip+udp://{}", endpoint.local_addr()?);
                let key = EddsaPrivateKey::from_seed([29; 32]);
                let mut scratch = [0; 128];
                let mut builder = HelloBuilder::new(&mut scratch, server.limits.hello);
                builder.add_address(address.as_bytes())?;
                let hello = builder.sign(&key, AbsoluteTime::NEVER, server.limits.pils_profile.hello())?;
                let mut message = vec![0; hello.message_len()?];
                hello.encode_message(&mut message)?;
                let anchor = server.anchor()?;
                server.discovery.observe(&message, None, anchor.now, false)?;
                assert!(!server.hints(anchor)?);

                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let (_, slot, mut cli) = local_socket(&mut server, &listener).await?;
                let request = hello::encode_url(Some(hello))?;
                local_request(&mut server, slot, &mut cli, &request).await?;
                assert!(server.hints(server.anchor()?)?);
                let event = next(&mut server).await?;
                assert!(matches!(event, crate::ip::Event::Connected(peer)
                    if peer.identity().0 == *key.public_key().as_bytes() && peer.endpoint() == endpoint.local_addr()?));
                server.ip_event(event)?;
                close_model(&mut server).await
            })
            .await?
        })
}

async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut header = [0; HEADER_LEN];
    stream.read_exact(&mut header).await?;
    let length = MessageHeader::decode(&header)
        .map_err(std::io::Error::other)?
        .size();
    let mut frame = vec![0; length];
    frame[..HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut frame[HEADER_LEN..]).await?;
    Ok(frame)
}

async fn expect_eof(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<()> {
    if stream.read(&mut [0; 1]).await? == 0 {
        return Ok(());
    }
    Err(std::io::Error::other("unexpected request before close"))
}

async fn identity<'id>(server: &mut Server<'id>) -> TestResult<Identity<'id>> {
    loop {
        if let signer::Event::Identity { identity } =
            poll_fn(|cx| server.signer.poll(cx, None)).await?
        {
            return Ok(identity);
        }
    }
}

async fn observe_pils_identity(server: &mut Server<'_>) -> TestResult<Event> {
    let identity = identity(server).await?;
    Ok(server.pils_identity(identity, server.anchor()?)?)
}

#[derive(Clone, Copy)]
enum Startup {
    Match,
    Mismatch,
    LoseSigner,
}

async fn expect_pils_loss(server: &mut Server<'_>) -> TestResult {
    let mut observed = None;
    let error = loop {
        match server
            .drive(&[], None, &mut FixedEntropy, |event| {
                if let Event::Error {
                    provider: Provider::Pils,
                    cause,
                } = event
                {
                    observed = Some(cause);
                }
            })
            .await
        {
            Err(error) => break error,
            Ok(Progress::Activity | Progress::Ready) => {}
            Ok(Progress::Closed) => return Err("PILS loss appeared as a clean DHT stop".into()),
        }
    };
    if !matches!(error.0.as_ref(), Cause::Pils(pils::LossCause::Eof))
        || !observed.is_some_and(|cause| Arc::ptr_eq(&cause, &error.0))
        || server.is_ready()
    {
        return Err("PILS EOF was not retained as the observed terminal cause".into());
    }
    close_model(server).await?;
    if !server.report().quiescent
        || server
            .report()
            .errors
            .iter()
            .flatten()
            .filter(|cause| Arc::ptr_eq(cause, &error.0))
            .count()
            != 1
    {
        return Err("DHT did not drain with exactly one record of the original PILS loss".into());
    }
    Ok(())
}

async fn bootstrap_identities(core_first: bool, startup: Startup) -> TestResult {
    let dir = Directory::new()?;
    let core_path = dir.0.join("c.sock");
    let pils_path = dir.0.join("p.sock");
    let core_listener = crate::test_support::Listener::bind(&core_path).await?;
    let pils_listener = crate::test_support::Listener::bind(&pils_path).await?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let expiration = AbsoluteTime::from_micros(clock.sample()?.now.as_micros() + 60_000_000);
    let pils_key = EddsaPrivateKey::from_seed([21; 32]);
    let pils_peer = *pils_key.public_key().as_bytes();
    let core_peer = match startup {
        Startup::Match | Startup::LoseSigner => pils_peer,
        Startup::Mismatch => *EddsaPrivateKey::from_seed([22; 32]).public_key().as_bytes(),
    };
    let limits = Limits::default();
    let (update, _) = announcement(&pils_key, limits, expiration, &[])?;
    let (disconnect, loss) = tokio::sync::oneshot::channel::<()>();
    let mut pils = Actor(tokio::spawn(async move {
        let (mut stream, _) = pils_listener.accept().await?;
        stream.write_all(&update).await?;
        match startup {
            Startup::LoseSigner => loss.await.map_err(std::io::Error::other),
            _ => expect_eof(&mut stream).await,
        }
    }));
    let mut core = Actor(tokio::spawn(async move {
        let (mut stream, _) = core_listener.accept().await?;
        let init = read_frame(&mut stream).await?;
        if !matches!(Request::decode(&init), Ok(Request::Init { .. })) {
            return Err(std::io::Error::other("missing CORE INIT"));
        }
        let mut reply = [0; 128];
        let len = Response::InitReply {
            identity: PeerId(core_peer),
            class: PeerClass::SERVER,
        }
        .encode(&mut reply, limits.core_order)
        .map_err(std::io::Error::other)?;
        stream.write_all(&reply[..len]).await?;
        expect_eof(&mut stream).await
    }));
    let endpoint = |path| EndpointSource::unix_with_clock(path, clock.clone());
    let ports = Ports {
        underlays: Underlays::Gnunet(GnunetPorts {
            core: endpoint(core_path),
            nse: None,
            peerstore: endpoint(dir.0.join("unused")),
            transport: endpoint(dir.0.join("unused")),
        }),
        pils: endpoint(pils_path),
        clock,
        options: Default::default(),
        unix: Default::default(),
    };
    let blocks = Blocks {
        plugins: Vec::new(),
        group_profile: NativeEndian::native(),
        hello_profile: limits.pils_profile.hello(),
    };
    let mut instances = Instances::default();
    let mut server = Server::new(&mut instances, ports, limits, blocks)?;
    let first = if core_first {
        core_step(&mut server).await?
    } else {
        observe_pils_identity(&mut server).await?
    };
    if !matches!(first, Event::Activity(_)) || server.is_ready() || server.owner.is_some() {
        return Err("DHT started with only one local identity".into());
    }
    let second = if core_first {
        observe_pils_identity(&mut server).await
    } else {
        core_step(&mut server).await
    };
    if !matches!(startup, Startup::Mismatch) {
        if !matches!(second?, Event::Ready { peer } if peer == pils_peer) || !server.is_ready() {
            return Err("matching CORE and PILS did not activate DHT".into());
        }
    } else if !matches!(second, Err(error) if error.downcast_ref::<Error>()
        .is_some_and(|error| matches!(error.0.as_ref(), Cause::Identity)))
        || server.is_ready()
        || server.owner.is_some()
    {
        return Err("mismatched CORE and PILS did not refuse DHT startup".into());
    }
    if matches!(startup, Startup::LoseSigner) {
        disconnect
            .send(())
            .map_err(|()| "PILS fixture exited early")?;
        (&mut pils.0).await??;
        expect_pils_loss(&mut server).await?;
    } else {
        close_model(&mut server).await?;
        (&mut pils.0).await??;
    }
    (&mut core.0).await??;
    Ok(())
}

#[test]
fn waits_for_matching_core_and_pils_in_either_order() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for core_first in [true, false] {
                for startup in [Startup::Match, Startup::Mismatch] {
                    timeout(
                        Duration::from_secs(4),
                        bootstrap_identities(core_first, startup),
                    )
                    .await??;
                }
            }
            Ok(())
        })
}

#[test]
fn pils_loss_preserves_terminal_error_through_dht_drain() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(
                Duration::from_secs(4),
                bootstrap_identities(true, Startup::LoseSigner),
            )
            .await?
        })
}

async fn finish_send(server: &mut Server<'_>) -> TestResult {
    let anchor = server.anchor()?;
    while !server.sends.is_empty() {
        let source = server.core.as_mut().ok_or(Fault::NotReady)?;
        let progress = poll_fn(|cx| source.client.poll(cx, None)).await?;
        if let Event::Error { cause, .. } =
            server.core_event(progress, Some(anchor), &mut FixedEntropy)?
        {
            return Err(Error(cause).into());
        }
    }
    Ok(())
}

#[test]
fn hello_retries_keep_queue_credit_and_use_the_latest_same_key_announcement() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let dir = Directory::new()?;
                let core_path = dir.0.join("c.sock");
                let pils_path = dir.0.join("p.sock");
                let core_listener = crate::test_support::Listener::bind(&core_path).await?;
                let pils_listener = crate::test_support::Listener::bind(&pils_path).await?;
                let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
                let expiration =
                    AbsoluteTime::from_micros(clock.sample()?.now.as_micros() + 60_000_000);
                let key = EddsaPrivateKey::from_seed([21; 32]);
                let local = PeerId(*key.public_key().as_bytes());
                let first = PeerId([2; 32]);
                let second = PeerId([3; 32]);
                let limits = Limits {
                    native_sends: 1,
                    try_connect: false,
                    ..Limits::default()
                };
                let (old, old_wire) = announcement(&key, limits, expiration, &[b"b://first"])?;
                let (new, new_wire) =
                    announcement(&key, limits, expiration, &[b"a://last", b"z://new"])?;
                let mut pils = Actor(tokio::spawn(async move {
                    let (mut stream, _) = pils_listener.accept().await?;
                    stream.write_all(&old).await?;
                    stream.write_all(&new).await?;
                    expect_eof(&mut stream).await
                }));
                let mut core_actor = Actor(tokio::spawn(async move {
                    let (mut stream, _) = core_listener.accept().await?;
                    let init = read_frame(&mut stream).await?;
                    if !matches!(Request::decode(&init), Ok(Request::Init { .. })) {
                        return Err(std::io::Error::other("missing CORE INIT"));
                    }
                    let mut response_bytes = [0; 128];
                    for response in [
                        Response::InitReply {
                            identity: local,
                            class: PeerClass::SERVER,
                        },
                        Response::Connected {
                            peer: first,
                            class: PeerClass::ROUTER,
                        },
                        Response::Connected {
                            peer: second,
                            class: PeerClass::ROUTER,
                        },
                    ] {
                        let len = response
                            .encode(&mut response_bytes, limits.core_order)
                            .map_err(std::io::Error::other)?;
                        stream.write_all(&response_bytes[..len]).await?;
                    }
                    for (target, wire) in
                        [(first, &old_wire), (first, &new_wire), (second, &new_wire)]
                    {
                        let request = read_frame(&mut stream).await?;
                        let Request::SendRequest {
                            peer,
                            size,
                            request_id,
                            ..
                        } = Request::decode(&request).map_err(std::io::Error::other)?
                        else {
                            return Err(std::io::Error::other("missing CORE SEND_REQUEST"));
                        };
                        if peer != target || usize::from(size) != HEADER_LEN + wire.len() {
                            return Err(std::io::Error::other("wrong CORE request target or size"));
                        }
                        let response = Response::SendReady {
                            peer,
                            size,
                            request_id,
                        };
                        let len = response
                            .encode(&mut response_bytes, limits.core_order)
                            .map_err(std::io::Error::other)?;
                        stream.write_all(&response_bytes[..len]).await?;
                        let request = read_frame(&mut stream).await?;
                        let Request::Send { peer, messages, .. } =
                            Request::decode(&request).map_err(std::io::Error::other)?
                        else {
                            return Err(std::io::Error::other("missing CORE SEND"));
                        };
                        let envelope =
                            CoreEnvelope::decode(messages).map_err(std::io::Error::other)?;
                        if peer != target || envelope.inner() != wire.as_slice() {
                            return Err(std::io::Error::other("wrong HELLO target or bytes"));
                        }
                    }
                    expect_eof(&mut stream).await
                }));
                let endpoint = |path| EndpointSource::unix_with_clock(path, clock.clone());
                let unused = || endpoint(dir.0.join("unused"));
                let ports = Ports {
                    underlays: Underlays::Gnunet(GnunetPorts {
                        core: endpoint(core_path),
                        nse: None,
                        peerstore: unused(),
                        transport: unused(),
                    }),
                    pils: endpoint(pils_path),
                    clock,
                    options: Default::default(),
                    unix: Default::default(),
                };
                let blocks = Blocks {
                    plugins: Vec::new(),
                    group_profile: NativeEndian::native(),
                    hello_profile: limits.pils_profile.hello(),
                };
                let mut instances = Instances::default();
                let mut server = Server::new(&mut instances, ports, limits, blocks)?;
                let previous = identity(&mut server).await?;
                let anchor = server.anchor()?;
                server.pils_identity(previous, anchor)?;
                while server.peers.len() < 2 {
                    if let Event::Error { cause, .. } = core_step(&mut server).await? {
                        return Err(Error(cause).into());
                    }
                }
                assert!(server.hello_work(anchor)?);
                assert!(!server.hello_work(anchor)?);
                assert_eq!(
                    server.peers.iter().filter(|row| row.hello_pending).count(),
                    1
                );

                let replacement = identity(&mut server).await?;
                assert_eq!(previous.peer(), replacement.peer());
                assert_ne!(previous.revision(), replacement.revision());
                assert!(
                    Frame::decode(&server.local_hello_reply(anchor.now)?)?
                        .payload()
                        .is_empty()
                );
                server.pils_identity(replacement, anchor)?;
                assert!(!server.hello_work(anchor)?);
                assert!(server.peers.iter().all(|row| row.hello_pending));
                finish_send(&mut server).await?;

                let later = Anchor {
                    now: expiration.as_micros() + 1,
                    ..anchor
                };
                assert!(!server.hello_work(later)?);
                assert!(
                    Frame::decode(&server.local_hello_reply(later.now)?)?
                        .payload()
                        .is_empty()
                );
                for remaining in [1, 0] {
                    assert!(server.hello_work(anchor)?);
                    assert_eq!(
                        server.peers.iter().filter(|row| row.hello_pending).count(),
                        remaining
                    );
                    finish_send(&mut server).await?;
                }
                assert!(!server.hello_work(anchor)?);
                assert_eq!(server.report.core_written, 3);
                close_model(&mut server).await?;
                (&mut core_actor.0).await??;
                (&mut pils.0).await??;
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await??;
            Ok(())
        })
}
