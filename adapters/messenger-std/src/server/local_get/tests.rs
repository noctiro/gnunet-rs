
use super::{Reply, Server};
use crate::{
    EndpointSource, cadet,
    core::{
        self, Hash, Room, ServiceBootstrapOriginal,
        archive::CommittedRoomHistory,
        wire::{self, Response, body::Body},
    },
    history::{History, Limits as HistoryLimits, RoomTurn},
    server::{
        Lane, Lease, LeasePhase, Limits, Listener, Ports, ServiceOptions, UnixAccess,
        fixtures::{Failure, Member, NoEntropy},
    },
    test_support::Directory,
};
use gnunet_native::{DirectorySync, filesystem::Directory as NativeDirectory};
use gnunet_pils::client as pc;
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{AbsoluteTime, RelativeTime};
use std::{future::poll_fn, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};

type Host<'c, 'slots, 'p> = Server<'c, 'slots, 'p, NoEntropy, 1>;

fn identify<'p>(
    server: &mut Host<'_, '_, 'p>,
    instance: &'p mut pc::Instance,
    now: AbsoluteTime,
) -> Result<(), Failure> {
    let hello = gnunet_pils::HelloLimits {
        maximum_input_bytes: 4096,
        maximum_address_bytes: 2048,
        maximum_addresses: 16,
    };
    let profile = server.limits.pils_profile;
    let producer = gnunet_pils::Service::<4096>::new(
        gnunet_pils::MasterKey::from_seed([9; 32]),
        profile,
        now.as_micros(),
        hello,
    )?;
    let mut observer = pc::Client::<1>::new(instance, profile, hello)?;
    let epoch = observer.begin_connection(now)?;
    let mut frame = producer.announcement().to_vec();
    let pc::Inbound::Identity { identity, .. } =
        observer.receive(epoch, &mut frame, &mut [0; 2048], now)?
    else {
        return Err("missing verified PILS identity".into());
    };
    server.observe_identity(identity)?;
    assert!(server.identity_step()?);
    Ok(())
}

async fn admit<'c>(
    server: &mut Host<'c, '_, '_>,
    listener: &TcpListener,
    row: usize,
    room: Room<'c>,
    member: &Member<'c>,
) -> Result<TcpStream, Failure> {
    let peer = TcpStream::connect(listener.local_addr()?).await?;
    let accepted = poll_fn(|cx| Listener::Tcp(listener).poll_canonical_connection(cx)).await?;
    server
        .admit(accepted, &mut |_| {})?
        .ok_or(Fault::PermissionDenied)?;
    let app = server.apps[row].as_mut().ok_or(Fault::NotFound)?;
    app.has_request = true;
    app.public = Some(member.public);
    app.rooms.push(Lease {
        room,
        source: member.source,
        phase: LeasePhase::Active,
        pending_entry: None,
        pending_open: None,
        counted: false,
        bootstrap: None,
        proposed_id: None,
        proposal_until: None,
        sync_until: None,
    });
    Ok(peer)
}

async fn expect_original(
    server: &mut Host<'_, '_, '_>,
    row: usize,
    socket: &mut TcpStream,
    hash: Hash,
) -> Result<(), Failure> {
    let mut frame = [0; 512];
    let len = read_output(server, row, socket, &mut frame).await?;
    assert!(
        matches!(
            Response::decode(&frame[..len], server.limits.profile)?,
            Response::Receive { hash: actual, flags, .. } if *actual == hash && flags & 8 == 0
        ),
        "GET did not deliver the selected original without RECENT"
    );
    Ok(())
}

async fn read_output(
    server: &mut Host<'_, '_, '_>,
    row: usize,
    socket: &mut TcpStream,
    frame: &mut [u8],
) -> Result<usize, Failure> {
    timeout(Duration::from_secs(2), async {
        while server.apps[row]
            .as_ref()
            .is_some_and(|app| app.output.is_some())
        {
            poll_fn(|cx| server.app_write(cx, row, &mut |_| {})).await?;
        }
        socket.read_exact(&mut frame[..2]).await?;
        let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        assert!((2..=frame.len()).contains(&len), "invalid frame size {len}");
        socket.read_exact(&mut frame[2..len]).await?;
        Ok::<usize, Failure>(len)
    })
    .await?
}

async fn flush_history(server: &mut Host<'_, '_, '_>) -> Result<(), Failure> {
    server
        .history
        .as_mut()
        .ok_or(Fault::NotFound)?
        .flush(&mut server.core, &mut |_| {})
        .await?;
    Ok(())
}

async fn send_request(
    server: &mut Host<'_, '_, '_>,
    socket: &mut TcpStream,
    request: wire::Request<'_>,
) -> Result<(), Failure> {
    let mut input = vec![0; request.encoded_len()?];
    let len = request.encode(&mut input)?;
    socket.write_all(&input[..len]).await?;
    // Native polling binds the frame to its input deadline before dispatch.
    timeout(Duration::from_secs(2), async {
        while !server.apps[0]
            .as_ref()
            .ok_or(Fault::NotFound)?
            .has_complete_input()
        {
            poll_fn(|cx| server.app_poll(cx, 0, &mut |_| {})).await?;
        }
        Ok::<(), Failure>(())
    })
    .await??;
    assert!(server.process_app(0, &mut |_| {})?);
    server.drain_events();
    Ok(())
}

#[tokio::test]
async fn local_send_uses_the_ipc_budget_and_receives_a_larger_frame() -> Result<(), Failure> {
    use crate::server::relay::LiveStep;

    let mut core_instance = core::Instance::new();
    let mut cadet_instance = cadet::Instance::new();
    let mut pils_instance = pc::Instance::new();
    let mut observer_instance = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let now = clock.sample()?.now;
    let limits = Limits {
        clients: 1,
        rooms: 1,
        client_rooms: 1,
        tunnels: 1,
        deliveries: 2,
        signatures: 1,
        min_routers: 0,
        frame_bytes: 65_200,
        ..Limits::default()
    };
    let mut server = Host::new(
        &mut core_instance,
        crate::server::CadetStorage::new(&mut cadet_instance, &mut ports, &mut channels),
        &mut pils_instance,
        core::Limits::default(),
        limits,
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock("/unused-cadet".into(), clock.clone()),
            pils: EndpointSource::unix_with_clock("/unused-pils".into(), clock),
        },
        NoEntropy,
    )?;
    server.last_now = now.as_micros();
    identify(&mut server, &mut observer_instance, now)?;
    let key = [1; 64];
    let index = server.ensure_room(key)?;
    let room = server.rooms[index].as_ref().ok_or(Fault::NotFound)?.room;
    let author = Member::attach(&mut server.core, room, 21)?;
    let join = author.submit(
        &mut server,
        room,
        &[0; 64],
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&author.public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        now,
    )?;
    while matches!(server.deliver_messages()?, LiveStep::Progress) {}
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut socket = admit(&mut server, &listener, 0, room, &author).await?;

    let text = vec![b'x'; 64_800];
    let mut original = vec![0; wire::MAX_RECEIVE_MESSAGE_BYTES];
    let len = author.encode(
        &join,
        Body::Text {
            text: wire::body::Text::new(&text)?,
        },
        now,
        limits.profile,
        &mut original,
    )?;
    let original = &original[..len];
    let request = wire::Request::Send {
        key: &key,
        message: wire::SensitiveBytes::new(original),
    };
    assert!(len > core::carrier::MAX_FRAME_BYTES);
    assert!(request.encoded_len()? <= limits.frame_bytes);
    assert!(wire::RECV_PREFIX + len > limits.frame_bytes);
    send_request(&mut server, &mut socket, request).await?;
    server.core.advance(room, now.as_micros())?;
    server.drain_events();
    assert!(server.process_app(0, &mut |_| {})?);
    assert!(matches!(server.deliver_messages()?, LiveStep::Progress));
    assert!(server.app_output(0, &mut |_| {})?);
    let mut output = vec![0; wire::RECV_PREFIX + len];
    let response_len = read_output(&mut server, 0, &mut socket, &mut output).await?;
    assert!(matches!(
        Response::decode(&output[..response_len], limits.profile)?,
        Response::Receive { key: room_key, flags, message, .. }
            if *room_key == key && flags == (wire::receive_flag::SENT | wire::receive_flag::RECENT)
                && message.expose() == original
    ));
    Ok(())
}

async fn replay_names<'c>(
    server: &mut Host<'c, '_, '_>,
    room: Room<'c>,
    socket: &mut TcpStream,
    original: (&Hash, &[u8]),
) -> Result<Vec<Hash>, Failure> {
    let cursor = server.core.service_bootstrap(room)?;
    server.apps[0].as_mut().ok_or(Fault::NotFound)?.rooms[0].bootstrap = Some(cursor);
    let mut names = Vec::new();
    while server.bootstrap()? {
        if server.tasks.lane(Lane::App(0)).next().is_none() {
            continue;
        }
        if !server.app_output(0, &mut |_| {})? {
            let history = server.history.as_mut().ok_or(Fault::NotFound)?;
            timeout(Duration::from_secs(2), poll_fn(|cx| history.poll_read(cx))).await??;
            assert!(server.app_output(0, &mut |_| {})?);
        }
        let mut frame = [0; wire::RECV_PREFIX + 512];
        let len = read_output(server, 0, socket, &mut frame).await?;
        let Response::Receive {
            hash,
            flags,
            message,
            ..
        } = Response::decode(&frame[..len], server.limits.profile)?
        else {
            return Err("expected one bootstrap original".into());
        };
        let kind = wire::envelope::Envelope::decode(message.expose())?
            .header()?
            .kind;
        if kind == wire::envelope::Kind::NAME {
            assert_eq!(
                flags, 1,
                "NAME bootstrap uses the exact current sender session"
            );
            if hash == original.0 {
                assert_eq!(message.expose(), original.1);
            }
            names.push(*hash);
        }
    }
    Ok(names)
}

fn detached_bootstrap_hashes(
    core: &core::Core<'_>,
    history: CommittedRoomHistory<'_, '_>,
) -> Result<Vec<Hash>, Failure> {
    let room = core.retained_rooms().next().ok_or(Fault::NotFound)?;
    let mut cursor = Some(core.service_bootstrap(room)?);
    let mut hashes = Vec::new();
    while let Some(current) = cursor {
        let (next, candidate) = core.step_service_bootstrap(current, Some(history), |_, _| true)?;
        if let Some(ServiceBootstrapOriginal::Detached(original)) = candidate {
            hashes.push(*original.hash());
        }
        cursor = next;
    }
    Ok(hashes)
}

#[tokio::test]
async fn get_replay_and_delete_use_selected_objects_after_restart() -> Result<(), Failure> {
    const KEY: Hash = [1; 64];
    let directory = Directory::new()?;
    if NativeDirectory::open(&directory.0)?.sync()? == DirectorySync::Unavailable {
        return Ok(());
    }
    let path = directory.0.join("history");
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let ports_for = || Ports {
        options: ServiceOptions::default(),
        unix: UnixAccess::default(),
        clock: clock.clone(),
        cadet: EndpointSource::unix_with_clock(directory.0.join("unused-cadet"), clock.clone()),
        pils: EndpointSource::unix_with_clock(directory.0.join("unused-pils"), clock.clone()),
    };
    let limits = Limits {
        clients: 1,
        rooms: 1,
        client_rooms: 1,
        tunnels: 1,
        deliveries: 2,
        signatures: 1,
        min_routers: 0,
        ..Limits::default()
    };
    let core_limits = core::Limits {
        messages_per_room: 6,
        ..core::Limits::default()
    };
    let now = clock.sample()?.now;
    let (hash, sibling, successor, signed, generation) = {
        let mut state = core::Instance::new();
        let mut restored = core::Instance::new();
        let mut cadet = cadet::Instance::new();
        let mut pils = pc::Instance::new();
        let mut observer = pc::Instance::new();
        let mut ports = [cadet::PortSlot::new()];
        let mut channels = [cadet::ChannelSlot::new()];
        let mut server = Host::new(
            &mut state,
            crate::server::CadetStorage::new(&mut cadet, &mut ports, &mut channels),
            &mut pils,
            core_limits,
            limits,
            ports_for(),
            NoEntropy,
        )?;
        server.try_install_history(&mut Some(History::open(
            &mut restored,
            &path,
            core_limits,
            limits.profile,
            HistoryLimits::default(),
        )?))?;
        server.last_now = now.as_micros();
        identify(&mut server, &mut observer, now)?;
        flush_history(&mut server).await?;

        let room = server.core.room(KEY, None)?;
        let author = Member::attach(&mut server.core, room, 21)?;
        let join = author.submit(
            &mut server,
            room,
            &[0; 64],
            Body::Join {
                epoch: &[0; 64],
                public_key: wire::PublicKey::new(&author.public)?,
                hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
            },
            now,
        )?;
        let hash = author.submit(
            &mut server,
            room,
            &join,
            Body::Name {
                name: wire::body::Text::new(b"selected original")?,
            },
            now,
        )?;
        let sibling = author.submit(
            &mut server,
            room,
            &hash,
            Body::Name {
                name: wire::body::Text::new(b"another archived name")?,
            },
            now,
        )?;
        let text = author.submit(
            &mut server,
            room,
            &sibling,
            Body::Text {
                text: wire::body::Text::new(b"no chat replay")?,
            },
            now,
        )?;
        let signed = server
            .core
            .message(room, &hash)?
            .original()
            .ok_or(Fault::NotFound)?
            .to_vec();
        let successor = author.submit(
            &mut server,
            room,
            &text,
            Body::Name {
                name: wire::body::Text::new(b"before restart")?,
            },
            now,
        )?;
        flush_history(&mut server).await?;
        for archived in [&hash, &sibling, &text] {
            assert!(server.core.retained_id(room, archived)?.is_none());
        }
        server.close_all(&mut |_| {});
        let stopped = server
            .finish_history(&mut |_| {})
            .await?
            .ok_or(Fault::NotFound)?;
        (hash, sibling, successor, signed, stopped.generation)
    };

    let mut state = core::Instance::new();
    let mut restored = core::Instance::new();
    let mut cadet = cadet::Instance::new();
    let mut pils = pc::Instance::new();
    let mut observer = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let mut server = Host::new(
        &mut state,
        crate::server::CadetStorage::new(&mut cadet, &mut ports, &mut channels),
        &mut pils,
        core_limits,
        limits,
        ports_for(),
        NoEntropy,
    )?;
    server.try_install_history(&mut Some(History::open(
        &mut restored,
        &path,
        core_limits,
        limits.profile,
        HistoryLimits::default(),
    )?))?;
    assert_eq!(server.history_generation(), Some(generation));
    let now = clock.sample()?.now;
    server.last_now = now.as_micros();
    identify(&mut server, &mut observer, now)?;
    let index = server.ensure_room(KEY)?;
    let room = server.rooms[index].as_ref().ok_or(Fault::NotFound)?.room;
    assert!(server.core.retained_id(room, &hash)?.is_none());

    let author = Member::attach(&mut server.core, room, 21)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut socket = admit(&mut server, &listener, 0, room, &author).await?;
    assert!(server.core.service_member(author.source)?.is_none());
    let latest = author.submit(
        &mut server,
        room,
        &successor,
        Body::Name {
            name: wire::body::Text::new(b"after restart")?,
        },
        now,
    )?;
    assert!(server.core.service_member(author.source)?.is_some());
    flush_history(&mut server).await?;

    let history = server.history.as_ref().ok_or(Fault::NotFound)?;
    let page = history
        .room(&KEY)
        .and_then(|room| room.detached_original_location(&hash))
        .ok_or(Fault::NotFound)?
        .page();
    assert!(history.cached_page(page).is_none());
    let generation = server.history_generation();

    send_request(
        &mut server,
        &mut socket,
        wire::Request::Get {
            key: &KEY,
            hash: &hash,
        },
    )
    .await?;
    assert!(server.app_output(0, &mut |_| {})?, "select the GET reply");
    assert!(
        !server.app_output(0, &mut |_| {})?,
        "await the selected object's bytes"
    );

    let history = server.history.as_mut().ok_or(Fault::NotFound)?;
    timeout(Duration::from_secs(2), poll_fn(|cx| history.poll_read(cx))).await??;
    assert!(history.cached_page(page).is_some());
    assert!(server.app_output(0, &mut |_| {})?);
    let mut frame = [0; wire::RECV_PREFIX + 512];
    let len = read_output(&mut server, 0, &mut socket, &mut frame).await?;
    assert!(
        matches!(
            Response::decode(&frame[..len], limits.profile)?,
            Response::Receive { key, hash: actual, flags: 1, message, .. }
                if *key == KEY && *actual == hash && message.expose() == signed.as_slice()
        ),
        "GET must return the original signed frame with SENT and without RECENT"
    );
    assert_eq!(server.history_generation(), generation);
    assert_eq!(
        replay_names(&mut server, room, &mut socket, (&hash, &signed)).await?,
        [hash, sibling, successor, latest],
    );

    let delay = RelativeTime::from_micros(1_000_000);
    let deadline = now.as_micros() + delay.as_micros();
    let mut deletion = [0; 256];
    let len = author.encode(
        &latest,
        Body::Deletion { hash: &hash, delay },
        now,
        limits.profile,
        &mut deletion,
    )?;
    send_request(
        &mut server,
        &mut socket,
        wire::Request::Send {
            key: &KEY,
            message: wire::SensitiveBytes::new(&deletion[..len]),
        },
    )
    .await?;
    let history = server.history.as_mut().ok_or(Fault::NotFound)?;
    while matches!(
        history.advance_room(&mut server.core, room, now.as_micros())?,
        RoomTurn::Progress
    ) {}
    server.drain_events();
    flush_history(&mut server).await?;
    let history = server.history.as_ref().ok_or(Fault::NotFound)?;
    let scheduled = history
        .room(&KEY)
        .and_then(|room| room.detached_original_location(&hash))
        .ok_or(Fault::NotFound)?;
    assert_ne!(scheduled.page(), page);
    assert!(
        history.cached_page(page).is_none(),
        "a replacement cannot lend stale bytes"
    );
    assert_eq!(history.deletion_deadline(&server.core), Some(deadline));

    let delete = server.core.service_state(room)?.previous;
    assert!(
        matches!(server.core.message(room, &delete)?.body()?, Body::Deletion { hash: target, .. } if *target == hash)
    );
    author.submit(
        &mut server,
        room,
        &delete,
        Body::Name {
            name: wire::body::Text::new(b"after delete")?,
        },
        now,
    )?;
    flush_history(&mut server).await?;
    assert!(server.core.retained_id(room, &delete)?.is_none());
    let indexed = server
        .history
        .as_ref()
        .and_then(|history| history.room(&KEY))
        .ok_or(Fault::NotFound)?;
    assert!(indexed.detached_original_location(&delete).is_some());
    let before_delete = detached_bootstrap_hashes(&server.core, indexed)?;
    assert!(before_delete.starts_with(&[hash, sibling]));
    let survivors = &before_delete[1..];

    server.close_all(&mut |_| {});
    let scheduled_generation = server
        .finish_history(&mut |_| {})
        .await?
        .ok_or(Fault::NotFound)?
        .generation;
    drop(server);

    let mut final_generation = scheduled_generation;
    for apply_identity in [false, true] {
        let mut server = Host::new(
            &mut state,
            crate::server::CadetStorage::new(&mut cadet, &mut ports, &mut channels),
            &mut pils,
            core_limits,
            limits,
            ports_for(),
            NoEntropy,
        )?;
        server.try_install_history(&mut Some(History::open(
            &mut restored,
            &path,
            core_limits,
            limits.profile,
            HistoryLimits::default(),
        )?))?;
        assert_eq!(server.history_generation(), Some(scheduled_generation));
        server.last_now = deadline;
        let history = server.history.as_mut().ok_or(Fault::NotFound)?;
        history.expire_deletion(&server.core, deadline)?;
        assert!(
            history.ready(),
            "cold expiry must wait for the first local peer"
        );
        assert_eq!(history.deletion_deadline(&server.core), None);
        if apply_identity {
            identify(
                &mut server,
                &mut observer,
                AbsoluteTime::from_micros(deadline),
            )?;
            let history = server.history.as_ref().ok_or(Fault::NotFound)?;
            assert_eq!(history.deletion_deadline(&server.core), Some(deadline));
        }
        server.close_all(&mut |_| {});
        final_generation = server
            .finish_history(&mut |_| {})
            .await?
            .ok_or(Fault::NotFound)?
            .generation;
        assert_eq!(
            final_generation > scheduled_generation,
            apply_identity,
            "only a run with an applied identity can publish the expired DELETE"
        );
        let index = server
            .history
            .as_ref()
            .and_then(|history| history.room(&KEY))
            .ok_or(Fault::NotFound)?;
        let expected = if apply_identity {
            survivors
        } else {
            &before_delete
        };
        assert_eq!(detached_bootstrap_hashes(&server.core, index)?, expected);
    }

    let mut fresh = core::Instance::new();
    let (mut history, restored) = History::open(
        &mut fresh,
        &path,
        core_limits,
        limits.profile,
        HistoryLimits::default(),
    )?;
    assert_eq!(history.generation(), final_generation);
    let room = history.room(&KEY).ok_or(Fault::NotFound)?;
    assert!(room.detached_original_location(&hash).is_none());
    assert!(room.detached_original_location(&delete).is_some());
    assert_eq!(
        detached_bootstrap_hashes(&restored.into_core(), room)?,
        survivors
    );
    assert!(
        room.sequence_for(&hash)?.is_some(),
        "the deletion retains the graph fact"
    );
    history.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn get_replies_resume_and_cancel_with_the_requesting_lease() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let now = clock.sample()?.now;
    let mut core_instance = core::Instance::new();
    let mut cadet_instance = cadet::Instance::new();
    let mut pils_instance = pc::Instance::new();
    let mut observer_instance = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let mut server = Host::new(
        &mut core_instance,
        crate::server::CadetStorage::new(&mut cadet_instance, &mut ports, &mut channels),
        &mut pils_instance,
        core::Limits::default(),
        Limits {
            clients: 2,
            rooms: 1,
            client_rooms: 1,
            tunnels: 1,
            deliveries: 3,
            signatures: 1,
            min_routers: 0,
            local_request: true,
            ..Limits::default()
        },
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(directory.0.join("unused-cadet"), clock.clone()),
            pils: EndpointSource::unix_with_clock(directory.0.join("unused-pils"), clock),
        },
        NoEntropy,
    )?;
    server.last_now = now.as_micros();
    identify(&mut server, &mut observer_instance, now)?;
    let key = [1; 64];
    let index = server.ensure_room(key)?;
    let room = server.rooms[index].as_ref().ok_or(Fault::NotFound)?.room;
    let author = Member::attach(&mut server.core, room, 21)?;
    let join = author.submit(
        &mut server,
        room,
        &[0; 64],
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&author.public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        now,
    )?;
    let mut previous = join;
    let mut text = |label| {
        let body = Body::Text {
            text: wire::body::Text::new(label)?,
        };
        previous = author.submit(&mut server, room, &previous, body, now)?;
        Ok::<_, Failure>(previous)
    };
    let [first, second, erased] = [
        text(b"first")?,
        text(b"second")?,
        text(b"erase before send")?,
    ];
    let reader = Member::attach(&mut server.core, room, 31)?;
    let epoch = server.core.service_state(room)?.epoch;
    let own_join = reader.submit(
        &mut server,
        room,
        &erased,
        Body::Join {
            epoch: &epoch,
            public_key: wire::PublicKey::new(&reader.public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        now,
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut a = admit(&mut server, &listener, 0, room, &author).await?;
    let mut b = admit(&mut server, &listener, 1, room, &reader).await?;

    server.get(1, 0, first)?;
    assert!(server.tasks.is_empty());
    assert!(
        server.apps[1]
            .as_ref()
            .ok_or(Fault::NotFound)?
            .controls
            .is_empty()
    );
    let missing = [9; 64];
    server.get(1, 0, missing)?;
    let notice = server.apps[1]
        .as_mut()
        .ok_or(Fault::NotFound)?
        .controls
        .pop_front()
        .ok_or(Fault::NotFound)?;
    assert!(matches!(
        Response::decode(notice.frame.bytes(), server.limits.profile)?,
        Response::Missing { key: actual_key, hash } if *actual_key == key && *hash == missing
    ));

    // Two selected leaves require four relations in a three-task pool.
    // The Core traversal is tested separately with branched tombstones.
    let id = |hash| {
        server
            .core
            .retained_id(room, hash)?
            .ok_or_else(|| core::Error::from(Fault::NotFound))
    };
    server.apps[0]
        .as_mut()
        .ok_or(Fault::NotFound)?
        .history_reply = Some(Reply {
        source: author.source,
        next: super::OutputOriginal::Resident(id(&first)?),
        rest: [super::OutputOriginal::Resident(id(&second)?)].into(),
        until: Instant::now() + server.limits.operation_lifetime,
    });
    assert!(server.advance_get(0)?);
    assert!(!server.advance_get(0)?);
    for (row, socket) in [(0, &mut a), (1, &mut b)] {
        assert!(server.queue_app_task(row, &mut |_| {})?);
        expect_original(&mut server, row, socket, first).await?;
    }
    assert!(server.advance_get(0)?);
    assert!(!server.advance_get(0)?);
    for (row, socket) in [(0, &mut a), (1, &mut b)] {
        assert!(server.queue_app_task(row, &mut |_| {})?);
        expect_original(&mut server, row, socket, second).await?;
    }
    assert!(server.tasks.is_empty());

    server.get(0, 0, erased)?;
    assert!(server.advance_get(0)?);
    author.submit(
        &mut server,
        room,
        &own_join,
        Body::Deletion {
            hash: &erased,
            delay: RelativeTime::from_micros(0),
        },
        now,
    )?;
    server.core.advance(room, now.as_micros() + 1)?;
    assert_eq!(
        server.core.message(room, &erased)?.phase(),
        core::MessagePhase::Deleted
    );
    for row in [0, 1] {
        assert!(server.queue_app_task(row, &mut |_| {})?);
        assert!(
            server.apps[row]
                .as_ref()
                .ok_or(Fault::NotFound)?
                .output
                .is_none()
        );
    }

    server.get(0, 0, first)?;
    assert!(server.advance_get(0)?);
    server.get(0, 0, second)?;
    assert!(!server.advance_get(0)?);
    assert!(
        server.apps[0]
            .as_ref()
            .ok_or(Fault::NotFound)?
            .history_reply
            .is_some()
    );
    assert!(server.queue_app_task(0, &mut |_| {})?);
    server.begin_room_close(0, 0)?;
    assert!(
        server.apps[0]
            .as_ref()
            .ok_or(Fault::NotFound)?
            .history_reply
            .is_none()
    );
    assert!(
        server
            .tasks
            .lane(Lane::App(0))
            .next()
            .is_some_and(|(_, task)| task.queued)
    );
    assert!(!server.queue_app_task(1, &mut |_| {})?);
    expect_original(&mut server, 0, &mut a, first).await?;
    assert!(server.tasks.is_empty());
    Ok(())
}
