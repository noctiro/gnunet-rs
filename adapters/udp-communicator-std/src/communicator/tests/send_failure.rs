//! Send failures at the native boundary and independent loopback transmission.
use super::*;

#[tokio::test(flavor = "current_thread")]
async fn sequential_send_results_reuse_storage_after_partial_ipc_writes() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local = Identity::from_seed([3; 32]);
        let (mut owner, mut service) = owner(&local).await?;
        let scratch = Scratch::new()?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        drain(&mut owner).await?;
        check(matches!(
            Request::decode(&read_frame(&mut service).await?)?,
            Request::Register { .. }
        ))?;

        let peer = Identity::from_seed([5; 32]).peer();
        let queue = 1;
        let reject_entropy = Cell::new(true);
        let mut first = None;
        for bytes in [1, 2] {
            let mid = [bytes; 8];
            service
                .write_all(&send(peer, queue, mid, &[0, 4, 0, 0])?)
                .await?;
            while owner.effects.is_empty() {
                poll_fn(|cx| {
                    owner.poll_step(
                        cx,
                        &local,
                        &mut journal,
                        100,
                        &mut Random(&reject_entropy),
                        &mut |_| Ok(1),
                    )
                })
                .await?;
            }
            let frame = &owner.effects.front().ok_or(Error::Stale)?.frame;
            let ptr = frame.bytes().as_ptr().addr();
            if let Some(first) = first {
                check(ptr == first)?;
            } else {
                first = Some(ptr);
            }

            check(matches!(owner.admit_effect()?, Some(Activity::Admitted)))?;
            poll_fn(|cx| owner.write(cx)).await?;
            check(
                owner
                    .pending_mq
                    .as_ref()
                    .is_some_and(|pending| pending.written_bytes == IPC_SLICE),
            )?;
            drain(&mut owner).await?;
            ack(&read_frame(&mut service).await?, peer, queue, mid, false)?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn native_discovery_refusal_releases_the_datagram() -> Test {
    tokio::time::timeout(Duration::from_secs(5), discovery_refusal()).await?
}
async fn discovery_refusal() -> Test {
    let local = Identity::from_seed([3; 32]);
    #[cfg(any(windows, target_os = "macos", target_os = "freebsd"))]
    let destination = UdpSocket::bind("127.0.0.1:0").await?;
    let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
    #[cfg(any(windows, target_os = "macos", target_os = "freebsd"))]
    let options = socket.shared()?;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        // A buffer below one atomic datagram yields a native refusal.
        let native = socket2::SockRef::from(options.as_ref());
        native.set_send_buffer_size(1)?;
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let refused = destination.local_addr()?;
    #[cfg(windows)]
    let refused = SocketAddr::from((
        std::net::Ipv4Addr::BROADCAST,
        destination.local_addr()?.port(),
    ));
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    let refused: SocketAddr = "127.0.0.1:0".parse()?;
    let (mut owner, _service) = owner_on(&local, socket).await?;
    owner.enable_discovery(Default::default())?;
    owner.update_interfaces(&[])?;
    let original_socket = owner.sockets.defaults()[0].local_address();
    // Use the native discovery send with an opaque fixture packet on a socket
    // bound to loopback; the platform-specific refusal precedes transmission.
    let interface = crate::discovery::Interface {
        source: original_socket,
        index: 1,
        broadcast: Some(std::net::Ipv4Addr::LOCALHOST),
    };
    let hard = Instant::now() + Duration::from_secs(2);
    owner.sockets.defaults_mut()[0].queue_discovery(
        original_socket,
        1,
        refused,
        1,
        [0; 96],
        hard,
    )?;
    #[cfg(windows)]
    {
        // Winsock can accept destination port zero. Disable broadcast admission
        // after discovery prepares the socket to get a native access refusal.
        let native = socket2::SockRef::from(options.as_ref());
        native.set_broadcast(false)?;
        check(!native.broadcast()?)?;
    }
    owner.discovery.as_mut().ok_or(Error::Stale)?.pending[0] = Some(crate::discovery::Pending {
        operation: 1,
        interface,
        target: refused,
    });
    let event = poll_fn(|cx| match owner.discovery_step(cx, &local, 100) {
        Ok(Some(event)) => Poll::Ready(Ok(event)),
        Ok(None) => Poll::Pending,
        Err(error) => Poll::Ready(Err(error)),
    })
    .await?;
    if !matches!(&event, Activity::DiscoveryFailed {
        socket: 0,
        operation: crate::discovery::Operation::Send { interface: original, target: intended },
        error: SocketError::Io(error),
    } if *original == interface && *intended == refused && error.raw_os_error().is_some())
    {
        return Err(format!("unexpected native discovery send result: {event:?}").into());
    }
    check(
        !owner.sockets.defaults()[0].has_pending_send()
            && owner.discovery.as_ref().ok_or(Error::Stale)?.pending[0].is_none(),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn failed_datagram_send_keeps_the_shared_socket_and_other_endpoint() -> Test {
    tokio::time::timeout(Duration::from_secs(5), queue_send_failure()).await?
}

async fn queue_send_failure() -> Test {
    let scratch = Scratch::new()?;
    let local = Identity::from_seed([3; 32]);
    let bad = Identity::from_seed([5; 32]);
    let good = Identity::from_seed([7; 32]);
    let refused_destination = UdpSocket::bind("127.0.0.1:0").await?;
    let refused = refused_destination.local_addr()?;
    let destination = UdpSocket::bind("127.0.0.1:0").await?;
    let target = destination.local_addr()?;
    let (mut owner, mut service) = owner(&local).await?;
    let original_socket = owner.sockets.defaults()[0].local_address();
    let original_generation = owner.transport_generation();
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
    let failures = Cell::new(0usize);
    let sent = Cell::new(0usize);
    let stage = Cell::new("registration");
    let reject_entropy = Cell::new(false);
    let driving = async {
        loop {
            let event = poll_fn(|cx| {
                // Admit a valid queue, then deliver a destination-specific I/O
                // refusal at the same boundary used by the native socket.
                if owner.sockets.defaults()[0]
                    .pending()
                    .is_some_and(|(target, _)| target == refused)
                {
                    return owner.transmit_with(cx, 100, |_, _| {
                        Poll::Ready(Err(SocketError::Io(
                            io::ErrorKind::ConnectionRefused.into(),
                        )))
                    });
                }
                owner.poll_step(
                    cx,
                    &local,
                    &mut journal,
                    100,
                    &mut Random(&reject_entropy),
                    &mut |_| Ok(1),
                )
            })
            .await?;
            match event {
                Activity::SendError {
                    socket,
                    peer,
                    target,
                    error,
                } => {
                    check(
                        socket == 0
                            && peer == bad.peer()
                            && target == refused
                            && error.kind() == io::ErrorKind::ConnectionRefused,
                    )?;
                    failures.set(failures.get() + 1);
                }
                Activity::NativeSent { .. } => sent.set(sent.get() + 1),
                _ => {}
            }
        }
    };
    let scenario = async {
        check(matches!(
            Request::decode(&read_frame(&mut service).await?)?,
            Request::Register { .. }
        ))?;
        stage.set("failed destination CREATE");
        service.write_all(&create(bad.peer(), refused)?).await?;
        let bad_queue = setup(&read_frame(&mut service).await?)?;
        check(matches!(
            Request::decode(&read_frame(&mut service).await?)?,
            Request::Created(_, true)
        ))?;
        stage.set("healthy destination CREATE");
        service.write_all(&create(good.peer(), target)?).await?;
        let good_queue = setup(&read_frame(&mut service).await?)?;
        check(matches!(
            Request::decode(&read_frame(&mut service).await?)?,
            Request::Created(_, true)
        ))?;
        stage.set("failed destination SEND result");
        service
            .write_all(&send(bad.peer(), bad_queue, [1; 8], &[0, 5, 0, 0, 0x11])?)
            .await?;
        ack(
            &read_frame(&mut service).await?,
            bad.peer(),
            bad_queue,
            [1; 8],
            false,
        )?;
        stage.set("failed destination DOWN");
        check(
            matches!(Request::decode(&read_frame(&mut service).await?)?,Request::QueueDown(q,p) if q==bad_queue && p==bad.peer()),
        )?;
        let message = [0, 5, 0, 0, 0x22];
        stage.set("healthy destination SEND result");
        service
            .write_all(&send(good.peer(), good_queue, [2; 8], &message)?)
            .await?;
        ack(
            &read_frame(&mut service).await?,
            good.peer(),
            good_queue,
            [2; 8],
            true,
        )?;
        let mut packet = [0; 2048];
        let size = destination.recv(&mut packet).await?;
        let mut scratch = [0; 2048];
        let opened = handshake::open(&good, &packet[..size], &mut scratch)?;
        check(
            opened.sender() == local.peer()
                && gnunet_udp_communicator_core::wire::Body::decode(opened.body())?.message
                    == Some(&message),
        )?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let result: Test = tokio::select! { result=driving=>result, result=scenario=>result };
    result.map_err(|error| -> Box<dyn std::error::Error> {
        format!(
            "stage={} failed={} sent={}: {error}",
            stage.get(),
            failures.get(),
            sent.get()
        )
        .into()
    })?;
    if failures.get() != 1
        || sent.get() != 1
        || owner.endpoints() != 1
        || owner.sockets.defaults()[0].local_address() != original_socket
        || owner.transport_generation() != original_generation
        || !owner.transport_attached()
    {
        return Err(format!(
            "original socket or surviving endpoint changed: failed={}, sent={}, endpoints={}",
            failures.get(),
            sent.get(),
            owner.endpoints(),
        )
        .into());
    }
    owner.close();
    Ok(())
}
