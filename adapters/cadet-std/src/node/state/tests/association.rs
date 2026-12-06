//! Native channel row recycling with actual application and peer owner tokens.

use super::*;
use gnunet_wire::official::cadet::{CLIENT_CHANNEL_BOUNDARY, Request};

#[test]
fn original_binding_and_ctn_drain_before_reusing_the_native_row()
-> Result<(), Box<dyn std::error::Error>> {
    let now = MonoInstant(0);
    let local = [1; 32];
    let remote = [2; 32];
    let port = [3; 64];
    let mut instance = app::Instance::new();
    let mut clients = [app::ClientSlot::new(); 2];
    let mut ports = [];
    let mut channels = [app::ChannelSlot::new(); 2];
    let mut message_bytes = [[0; 16]; 4];
    let mut messages = message_bytes
        .each_mut()
        .map(|bytes| app::MessageSlot::new(bytes));
    let mut service = app::Service::new(
        &mut instance,
        local,
        &mut clients,
        &mut ports,
        &mut channels,
        &mut messages,
        app::Limits {
            window: 1,
            loop_payload_bytes: 16,
            remote_payload_bytes: 16,
        },
    )?;
    let first = service.attach()?;
    let second = service.attach()?;
    let request = Request::ChannelCreate {
        channel: CLIENT_CHANNEL_BOUNDARY,
        peer: remote,
        port,
        options: 0,
    };
    let app::Event::ChannelCreated(original) = service.receive(first, request)? else {
        return Err(ProtocolError::NotReady.into());
    };
    let app::Event::ChannelCreated(replacement) = service.receive(second, request)? else {
        return Err(ProtocolError::NotReady.into());
    };
    assert_eq!(original.wire_id(), replacement.wire_id());
    let mut server = server::Server::new(
        service,
        server::Limits {
            clients: 2,
            io_slice_bytes: 64,
        },
        ServiceOptions::default(),
        UnixAccess::default(),
        Arc::new(SystemClock),
    )?;
    let context_domain = context::Instance::new();
    let mut contexts = [const { context::Slot::new() }; 1];
    let contexts = context::Registry::new(&context_domain, &mut contexts)?;
    let channel_domain = peer::Instance::new();
    let source_domain = identity_dh::Instance::new();
    let mut source_slots = [const { identity_dh::Slot::new() }; 1];
    let mut sources = identity_dh::Registry::new(&source_domain, &mut source_slots)?;
    let binding = sources.bind(local, 1)?;
    let mut skipped = [const { SkippedSlot::new() }; 1];
    let mut chains = [const { SkippedChainSlot::new() }; 1];
    let mut alternate_skipped = [const { SkippedSlot::new() }; 1];
    let mut alternate_chains = [const { SkippedChainSlot::new() }; 1];
    let mut sent = [0; 16];
    let mut received = [0; 16];
    let mut sends = [peer::SendSlot::new(&mut sent)];
    let mut receives = [peer::ReceiveSlot::new(&mut received)];
    let mut plaintext = [0; 256];
    let storage = crate::node::Storage {
        contexts,
        channel_domain: &channel_domain,
        tunnels: vec![controller::Stores {
            first: Storage::borrowed(&mut skipped, &mut chains)?,
            second: Storage::borrowed(&mut alternate_skipped, &mut alternate_chains)?,
        }],
        channels: vec![ChannelBuffers {
            sends: &mut sends,
            receives: &mut receives,
        }],
        plaintext: &mut plaintext,
    };
    let mut state = State::new(
        &mut server,
        storage,
        binding.source(),
        Limits {
            used_channels: 1,
            channel: peer::Limits {
                window: 1,
                payload_bytes: 16,
                ..peer::Limits::default()
            },
            tunnel: controller::Limits {
                crypto: gnunet_cadet::tunnel::Limits {
                    plaintext_bytes: 256,
                    maximum_gap: 1,
                },
                ..controller::Limits::default()
            },
            ..Limits::default()
        },
        Draw(5),
        now,
    )?;
    let mut book_domain = connection::Instance::new();
    let mut neighbors = [connection::NeighborSlot::new(); 2];
    let mut routes = [connection::RouteSlot::<2>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut origins = [connection::OriginSlot::new(); 1];
    let mut frame = [0; 512];
    let mut frames = [connection::FrameSlot::new(&mut frame)];
    let mut book = Book::new(
        &mut book_domain,
        local,
        connection::BookStorage {
            neighbors: &mut neighbors,
            routes: connection::RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        now,
        connection::Limits::default(),
    )?;

    assert!(state.outgoing(&mut book, now)?);
    let slot = state.app_index(original).ok_or(ProtocolError::NotReady)?;
    assert_eq!(state.app_index(replacement), None);
    let number = state.channels[slot].number.ok_or(ProtocolError::NotReady)?;
    // The first OPEN is due but has no route. It cannot suppress an unrelated
    // route alarm or its own original native expiry.
    let other = [13; 32];
    let neighbor = book.neighbor_up(other)?;
    let route_expiry = MonoInstant(1);
    let route = book
        .open_with_deadline(
            PathPeers::new(&[local, other]),
            [14; 32],
            connection::Authentication::Monotime(1),
            now,
            Some(route_expiry),
        )?
        .route;
    let Some(Endpoint::Opening { hard, .. }) = state.channels[slot].endpoint else {
        return Err(ProtocolError::NotReady.into());
    };
    let deadlines = state.deadlines(&book, now);
    assert_eq!(deadlines.canonical, Some(route_expiry));
    assert_eq!(deadlines.native, Some(hard));
    book.receive(
        neighbor,
        PeerMessage::ConnectionDestroy {
            reserved: 0,
            connection: route.connection(),
        },
        now,
    )?;
    book.release_route(route)?;
    let mut packet = [0; 128];
    let attempt = state.channels[slot]
        .owner
        .as_mut()
        .ok_or(ProtocolError::NotReady)?
        .prepare_next(now, &mut packet)?
        .ok_or(ProtocolError::NotReady)?
        .attempt();

    // Feed the channel layer after authentication, leaving the original OPEN
    // attempt pending until its independent terminal outcome is observed.
    state.channels[slot].receive(
        slot,
        &state.pending,
        &mut book,
        ChannelMessage::OpenAck {
            reserved: 0,
            channel: number.wire,
            port,
        },
        [9; 32],
        now,
    )?;
    assert!(state.service_channel(slot, now)?);
    assert_eq!(
        state.server.channel_info(original)?.phase,
        app::Phase::Ready
    );
    assert_eq!(state.app_index(original), Some(slot));

    state.channels[slot].receive(
        slot,
        &state.pending,
        &mut book,
        ChannelMessage::Destroy {
            reserved: 0,
            channel: number.wire,
        },
        [9; 32],
        now,
    )?;
    assert!(!state.service_channel(slot, now)?);
    assert!(state.ctns.get(number).is_some());
    assert_eq!(state.app_index(original), Some(slot));
    assert_eq!(state.channel_slots.occupied_from(0).next(), Some(slot));
    state.channels[slot]
        .owner
        .as_mut()
        .ok_or(ProtocolError::NotReady)?
        .settle(attempt, peer::Emission::Failed, now)?;
    assert!(state.service_channel(slot, now)?);
    assert!(state.application(now)?);
    assert!(state.service_channel(slot, now)?);
    assert_eq!(state.app_index(original), None);
    assert!(
        state.ctns.get(number).is_some(),
        "app close alone cannot release the wire number"
    );

    assert!(state.service_channel(slot, now)?);
    assert_eq!(state.ctns.get(number), None);
    assert_eq!(state.channel_slots.occupied_from(0).next(), None);

    // A replacement has a live direct hop, but two unrelated origins hold
    // every route slot, and one also holds the only CREATE frame slot.
    book.neighbor_up(remote)?;
    book.neighbor_ready(neighbor, true)?;
    book.open(
        PathPeers::new(&[local, other]),
        [15; 32],
        connection::Authentication::Unsigned,
        now,
    )?;
    let blocker = book
        .open(
            PathPeers::new(&[local, other]),
            [16; 32],
            connection::Authentication::Monotime(2),
            now,
        )?
        .route;
    assert_eq!(book.available_routes(), 0);
    assert!(state.outgoing(&mut book, now)?);
    assert_eq!(state.app_index(replacement), Some(slot));
    assert_eq!(state.app_index(original), None);
    let Some(Endpoint::Opening { expires, hard, .. }) = state.channels[slot].endpoint else {
        return Err(ProtocolError::NotReady.into());
    };
    let tunnel = state.channels[slot]
        .number
        .ok_or(ProtocolError::NotReady)?
        .tunnel;
    assert!(state.tunnels[tunnel].route.is_none());

    book.receive(
        neighbor,
        PeerMessage::ConnectionDestroy {
            reserved: 0,
            connection: blocker.connection(),
        },
        now,
    )?;
    book.release_route(blocker)?;
    let retry = MonoInstant(1);
    assert!(state.open_route(tunnel, &mut book, retry)?.is_none());
    assert!(state.tunnels[tunnel].route.is_none());
    let frame = book.next_frame().ok_or(ProtocolError::NotReady)?.frame;
    let attempt = book.start(frame)?;
    book.exposed(attempt)?;
    book.settle(attempt, true, retry)?;
    book.release_frame(frame)?;

    let route = state
        .open_route(tunnel, &mut book, retry)?
        .ok_or(ProtocolError::NotReady)?;
    assert_eq!(book.route_peers(route)?, &[local, remote]);
    assert!(matches!(state.channels[slot].endpoint,
        Some(Endpoint::Opening { expires: actual, hard: actual_hard, .. })
            if actual == expires && actual_hard == hard));
    Ok(())
}
