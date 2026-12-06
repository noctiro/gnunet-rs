//! An outbound node authenticates a listener discovered through an included HELLO.

use super::{Scratch, TestResult, loopback_endpoints, read_frame, read_pils_hello};
use gnunet_node_host::{CommunicatorSelection, Node, Settings};
use gnunet_service_runtime::clock::SystemClock;
use gnunet_wire::official::core::{self, ClassOrder, MessageTypes, Request, Response};
use std::{fs, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::UnixStream, sync::oneshot, time};

fn isolated(scratch: &Scratch) -> TestResult<Settings> {
    let mut settings = scratch.settings(Some(b"reference-deterministic"))?;
    for (section, key, value) in [
        (
            b"dht".as_slice(),
            b"DISABLE_TRY_CONNECT".as_slice(),
            b"YES".as_slice(),
        ),
        (b"dhtu-ip", b"ENABLED", b"NO"),
        (b"nat", b"ENABLE_IPSCAN", b"NO"),
        (b"peerstore", b"USE_INCLUDED_HELLOS", b"NO"),
        (b"topology-rust", b"DAEMON_LIFETIME", b"1 ms"),
    ] {
        settings.config.set_value(section, key, Some(value))?;
    }
    Ok(settings)
}

#[tokio::test(flavor = "current_thread")]
async fn topology_bootstraps_through_the_nodes_public_peerstore() -> TestResult {
    let listener = Scratch::create()?;
    let dialer = Scratch::create()?;
    let clock = Arc::new(SystemClock);
    let (listener_ready, listener_started) = oneshot::channel();
    let (stop_listener, listener_stopped) = oneshot::channel();
    let listening = Node::new(isolated(&listener)?)?.run(
        clock.clone(),
        Default::default(),
        async { listener_stopped.await.map_err(io::Error::other) },
        |ready| {
            listener_ready
                .send((ready.peer, loopback_endpoints(ready)?))
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        },
    );
    let check = async {
        let deadline = time::Instant::now() + Duration::from_secs(20);
        let result = async {
            let listener_peer = time::timeout_at(deadline, async {
                let (initial_peer, endpoints) = listener_started.await?;
                capture_hello(&listener.0, &dialer.0, initial_peer, endpoints).await
            })
            .await??;
            let mut settings = isolated(&dialer)?;
            settings.bootstrap_data_dir = Some(dialer.0.clone());
            settings.communicators = CommunicatorSelection::outbound_tcp_only();
            let (dialer_ready, dialer_started) = oneshot::channel();
            let (stop_dialer, dialer_stopped) = oneshot::channel();
            let dialing = Node::new(settings)?.run(
                clock,
                Default::default(),
                async { dialer_stopped.await.map_err(io::Error::other) },
                |ready| {
                    dialer_ready
                        .send(ready.peer)
                        .map_err(|_| io::ErrorKind::BrokenPipe.into())
                },
            );
            let observe_peers = async {
                let result = time::timeout_at(deadline, async {
                    let dialer_peer = dialer_started.await?;
                    tokio::try_join!(
                        wait_for_peer(&listener.0, listener_peer, dialer_peer),
                        wait_for_peer(&dialer.0, dialer_peer, listener_peer),
                    )?;
                    Ok::<(), Box<dyn std::error::Error>>(())
                })
                .await;
                let _requested = stop_dialer.send(());
                result?
            };
            let (peers, exit) = tokio::join!(biased; observe_peers, dialing);
            dialer.require_retired(exit?)?;
            peers
        }
        .await;
        let _requested = stop_listener.send(());
        result
    };
    let (result, exit) = tokio::join!(biased; check, listening);
    listener.require_retired(exit?)?;
    result
}

async fn capture_hello(
    listener: &Path,
    dialer: &Path,
    initial: [u8; 32],
    [tcp, udp]: [SocketAddr; 2],
) -> TestResult<[u8; 32]> {
    let tcp = format!("tcp://{tcp}");
    let udp = format!("udp://{udp}");
    let mut pils = UnixStream::connect(listener.join("pils")).await?;
    let mut storage = Vec::new();
    loop {
        let hello = read_pils_hello(&mut pils, &mut storage).await?;
        let peer = *hello.peer().as_bytes();
        if peer == initial || hello.address_count() < 2 {
            continue;
        }
        if hello.address_count() != 2
            || ![tcp.as_bytes(), udp.as_bytes()]
                .into_iter()
                .all(|expected| {
                    hello
                        .addresses()
                        .any(|address| address.as_bytes() == expected)
                })
        {
            return Err(
                "the bootstrap HELLO does not contain exactly the bound loopback addresses".into(),
            );
        }
        let mut url = vec![0; hello.url_len()?];
        let uri = hello.write_url(&mut url)?;
        let hellos = dialer.join("hellos");
        fs::create_dir(&hellos)?;
        fs::write(hellos.join("listener"), uri)?;
        return Ok(peer);
    }
}

async fn wait_for_peer(local: &Path, identity: [u8; 32], expected: [u8; 32]) -> TestResult {
    let socket = local.join("core");
    loop {
        match watch_peer(&socket, identity, expected).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error)
                if error.downcast_ref::<io::Error>().is_some_and(|error| {
                    matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                    )
                }) => {}
            Err(error) => return Err(error),
        }
        // PILS can publish the rotated identity before CORE's original session retires.
        time::sleep(Duration::from_millis(20)).await;
    }
}

async fn watch_peer(
    core_socket: &Path,
    identity: [u8; 32],
    expected: [u8; 32],
) -> TestResult<bool> {
    const ORDER: ClassOrder = if cfg!(target_endian = "little") {
        ClassOrder::Little
    } else {
        ClassOrder::Big
    };
    let mut stream = UnixStream::connect(core_socket).await?;
    let mut request = [0; core::INIT_PREFIX];
    Request::Init {
        options: 0,
        types: MessageTypes::new(&[]),
    }
    .encode(&mut request)?;
    stream.write_all(&request).await?;
    let Response::InitReply { identity: own, .. } =
        Response::decode(&read_frame(&mut stream).await?, ORDER)?
    else {
        return Err("CORE did not acknowledge its INIT request".into());
    };
    if own.0 != identity {
        return Ok(false);
    }
    loop {
        if let Response::Connected { peer, .. } =
            Response::decode(&read_frame(&mut stream).await?, ORDER)?
            && peer.0 == expected
        {
            return Ok(true);
        }
    }
}
