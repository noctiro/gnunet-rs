use super::*;
use gnunet_wire::official::cadet_peer::CONNECTION_CONTROL_LEN;

fn create<'path>(path: &'path [[u8; 32]], cid: [u8; 32]) -> PeerMessage<'path> {
    PeerMessage::ConnectionCreate {
        options_bytes: [2, 0, 0, 0],
        has_monotime_bytes: [0; 4],
        monotime: 0,
        monotime_signature: [0; 64],
        connection: cid,
        path: PathPeers::new(path),
    }
}
fn signed_create<'path>(
    path: &'path [[u8; 32]],
    cid: [u8; 32],
    monotime: u64,
    key: &gnunet_eddsa::EddsaPrivateKey,
) -> Result<PeerMessage<'path>, Error> {
    let mut purpose = [0; 16];
    ConnectionInitiatorPurpose { monotime }.encode(&mut purpose)?;
    let signature = key.sign(CONNECTION_INITIATOR_PURPOSE, &purpose)?;
    Ok(PeerMessage::ConnectionCreate {
        options_bytes: [2, 0, 0, 0],
        has_monotime_bytes: [1, 0, 0, 0],
        monotime,
        monotime_signature: *signature.as_bytes(),
        connection: cid,
        path: PathPeers::new(path),
    })
}
fn emit<'id, const P: usize>(
    book: &mut Book<'id, '_, '_, P>,
    now: u64,
    output: &mut [u8],
) -> Result<(Neighbor<'id>, usize), Error> {
    let queued = book.next_frame().ok_or(Error::NotReady)?;
    let length = queued.bytes.len();
    // Model the containing native owner's final immutable allocation/copy before
    // any start consumes an actual CORE permission or original attempt identity.
    output
        .get_mut(..length)
        .ok_or(Error::Capacity)?
        .copy_from_slice(queued.bytes);
    let frame = queued.frame;
    let target = queued.neighbor;
    let attempt = book.start(frame)?;
    book.exposed(attempt)?;
    assert_eq!(
        book.settle(attempt, true, MonoInstant(now))?.outcome,
        Outcome::Written
    );
    book.release_frame(frame)?;
    // Explicit modeled original CORE availability callback, never settle itself.
    book.neighbor_ready(target, true)?;
    Ok((target, length))
}

fn relay_gauges<const P: usize>(book: &Book<'_, '_, '_, P>) -> (u64, u64) {
    let snapshot = book.statistics();
    assert!(!snapshot.overflowed());
    let values = snapshot.values();
    (
        values[Metric::Routes as usize],
        values[Metric::BufferUse as usize],
    )
}

#[cfg(feature = "shared-frame")]
#[test]
fn shared_terminal_bytes_survive_original_slot_reuse() -> Result<(), Error> {
    let now = MonoInstant(0);
    let path = [[1; 32], [2; 32]];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new()];
    let mut routes = [RouteSlot::<2>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut frames = [FrameSlot::lazy(512)];
    let mut book = Book::new(
        &mut instance,
        path[0],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let neighbor = book.neighbor_up(path[1])?;
    book.neighbor_ready(neighbor, true)?;
    book.open(
        PathPeers::new(&path),
        [3; 32],
        Authentication::Unsigned,
        now,
    )?;
    let queued = book.next_frame().ok_or(Error::NotReady)?;
    let frame = queued.frame;
    let original = queued.bytes.as_ptr();
    let shared = book.try_share_frame(frame)?.ok_or(Error::NotReady)?;
    assert_eq!(shared.bytes().as_ptr(), original);
    assert_eq!(book.next_frame().map(|queued| queued.frame), Some(frame));
    book.cancel_frame(frame)?;
    assert_eq!(
        book.completion().map(|done| done.outcome),
        Some(Outcome::Unsent)
    );
    book.release_frame(frame)?;
    assert!(matches!(
        book.try_share_frame(frame),
        Err(Error::StaleGeneration)
    ));

    book.open(
        PathPeers::new(&path),
        [4; 32],
        Authentication::Unsigned,
        now,
    )?;
    let next = book.next_frame().ok_or(Error::NotReady)?;
    assert_ne!(next.frame, frame);
    assert_ne!(next.bytes.as_ptr(), original);
    for (bytes, expected) in [(shared.bytes(), [3; 32]), (next.bytes, [4; 32])] {
        assert!(
            matches!(PeerMessage::decode(bytes)?, PeerMessage::ConnectionCreate {
            connection, path: actual, ..
        } if connection == expected && actual == PathPeers::new(&path))
        );
    }
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn relay_retains_original_bytes_within_its_storage_budget() -> Result<(), Error> {
    use gnunet_wire::official::{
        FrameBuffer, FrameStorage, cadet_peer::EncryptedBody, core::TRAFFIC_PREFIX,
    };

    const WIRE_BYTES: usize = 512;
    let now = MonoInstant(0);
    let path = [[1; 32], [2; 32], [3; 32]];
    let connection = [4; 32];
    let mut expected = [0; WIRE_BYTES];
    let ciphertext = [0x96; WIRE_BYTES - ENCRYPTED_PREFIX];
    PeerMessage::Encrypted {
        reserved: 0x1020_3040,
        connection,
        header_mac: [0x37; 16],
        encrypted_header: [0x54; 40],
        body: EncryptedBody::new(&ciphertext)?,
    }
    .encode(&mut expected)?;
    let backed = || -> Result<FrameStorage, Error> {
        Ok(FrameBuffer::copy_from(&expected, TRAFFIC_PREFIX)?
            .freeze()
            .into())
    };
    let mut fixed = [0; WIRE_BYTES];
    let cases = [
        (
            "heap fits the whole allocation",
            FrameSlot::lazy(backed()?.retained_bytes()),
            true,
        ),
        (
            "heap fits only the wire bytes",
            FrameSlot::lazy(WIRE_BYTES),
            false,
        ),
        ("fixed storage", FrameSlot::new(&mut fixed), false),
    ];
    for (name, slot, reuse) in cases {
        let mut instance = Instance::new();
        let mut neighbors = [NeighborSlot::new(); 3];
        let mut routes = [RouteSlot::<3>::new()];
        let mut by_cid = [0];
        let mut by_endpoint = [0];
        let mut work = [Default::default()];
        let mut frames = [slot];
        let mut book = Book::new(
            &mut instance,
            path[1],
            BookStorage {
                neighbors: &mut neighbors,
                routes: RouteStorage::new(&mut routes, &mut by_cid, &mut by_endpoint, &mut work)?,
                origins: &mut [],
                frames: &mut frames,
            },
            now,
            Limits {
                frame_bytes: WIRE_BYTES,
                ..Limits::default()
            },
        )?;
        let previous = book.neighbor_up(path[0])?;
        let next = book.neighbor_up(path[2])?;
        let unrelated = book.neighbor_up([5; 32])?;
        book.neighbor_ready(previous, true)?;
        book.neighbor_ready(next, true)?;
        book.receive(previous, create(&path, connection), now)?;
        let mut wire = [0; WIRE_BYTES];
        assert_eq!(emit(&mut book, now.0, &mut wire)?.0, next);
        book.receive(
            next,
            PeerMessage::ConnectionCreateAck {
                reserved: 0,
                connection,
            },
            now,
        )?;
        assert_eq!(emit(&mut book, now.0, &mut wire)?.0, previous);

        let mut input = backed()?;
        let pointer = input.bytes().as_ptr();
        let observed_refusal = core::cell::Cell::new(false);
        let unexpected = |_: &mut Book<'_, '_, '_, 3>, _: Event<'_, '_>| {
            observed_refusal.set(true);
        };
        assert_eq!(
            book.receive_frame(unrelated, input.view(), now, unexpected),
            Err(Error::Authentication),
            "{name}"
        );
        assert!(matches!(input, FrameStorage::Unique(_)));
        assert_eq!(input.bytes().as_ptr(), pointer, "{name}");
        assert_eq!(book.statistics().values()[Metric::FullBuffer as usize], 0);

        book.receive_frame(previous, input.view(), now, |book, event| {
            let Event::Forwarded { frame, .. } = event else {
                return Err(Error::NotReady);
            };
            assert_eq!(book.frame_bytes(frame)?, expected, "{name}");
            assert_eq!(
                book.frame_bytes(frame)?.as_ptr() == pointer,
                reuse,
                "{name}"
            );
            Ok(())
        })??;
        assert_eq!(matches!(input, FrameStorage::Shared(_)), reuse, "{name}");
        assert_eq!(input.bytes(), expected, "{name}");
        assert_eq!(input.bytes().as_ptr(), pointer, "{name}");

        let mut refused = backed()?;
        let before = refused.bytes().as_ptr();
        assert_eq!(
            book.receive_frame(previous, refused.view(), now, unexpected),
            Err(Error::Capacity),
            "{name}"
        );
        assert!(matches!(refused, FrameStorage::Unique(_)));
        assert_eq!(refused.bytes().as_ptr(), before, "{name}");
        assert_eq!(refused.bytes(), expected, "{name}");
        assert!(
            !observed_refusal.get(),
            "refused input reached the observer: {name}"
        );
        let retry = PeerMessage::decode(refused.bytes())?;
        assert!(matches!(
            book.receive(previous, retry, now),
            Err(Error::Capacity)
        ));
        assert_eq!(book.statistics().values()[Metric::FullBuffer as usize], 1);

        assert_eq!(emit(&mut book, now.0, &mut wire)?, (next, WIRE_BYTES));
        assert_eq!(wire, expected, "{name}");
    }
    Ok(())
}

#[test]
fn drained_routes_reclaim_independently_of_earlier_teardown() -> Result<(), Error> {
    let now = MonoInstant(0);
    let [local, remote] = [[1; 32], [2; 32]];
    let path = [local, remote];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new()];
    let mut routes = [RouteSlot::<2>::new(); 4];
    let mut cid_order = [0; 4];
    let mut endpoint_order = [0; 4];
    let mut route_work = [Default::default(); 4];
    let mut buffers = [[0; 256]; 2];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let next = book.neighbor_up(remote)?;
    book.neighbor_ready(next, true)?;
    let [blocked, middle, first_ready, notice] = [1, 2, 3, 4].map(|tag| {
        let authentication = if tag == 1 {
            Authentication::Unsigned
        } else {
            Authentication::Monotime(1)
        };
        book.open(PathPeers::new(&path), [tag; 32], authentication, now)
            .map(|opened| opened.route)
    });
    let (blocked, middle, first_ready, notice) = (blocked?, middle?, first_ready?, notice?);
    let frame = book.next_frame().ok_or(Error::NotReady)?.frame;
    let attempt = book.start(frame)?;
    book.exposed(attempt)?;

    for route in [blocked, first_ready, middle] {
        let destroy = PeerMessage::ConnectionDestroy {
            reserved: 0,
            connection: route.connection(),
        };
        assert!(
            matches!(book.receive(next, destroy, now)?, Event::Retired(actual) if actual == route)
        );
    }
    book.close_route(notice)?;
    assert_eq!(book.available_routes(), 0);
    assert_eq!(book.releasable_route(), Some(first_ready));
    assert_eq!(book.release_route(blocked), Err(Error::WouldBlock));
    assert_eq!(book.release_route(notice), Err(Error::WouldBlock));

    assert_eq!(book.settle(attempt, true, now)?.outcome, Outcome::Written);
    assert_eq!(book.release_route(blocked), Err(Error::WouldBlock));
    book.release_frame(frame)?;
    book.release_route(middle)?;
    assert_eq!(book.releasable_route(), Some(first_ready));
    book.release_route(first_ready)?;
    assert_eq!(book.releasable_route(), Some(blocked));
    book.release_route(blocked)?;
    assert_eq!(book.releasable_route(), None);

    book.neighbor_ready(next, true)?;
    book.tick(now)?;
    assert_eq!(book.releasable_route(), None);
    let mut wire = [0; 256];
    let (target, length) = emit(&mut book, now.0, &mut wire)?;
    assert_eq!(target, next);
    assert_eq!(
        PeerMessage::decode(&wire[..length])?,
        PeerMessage::ConnectionDestroy {
            reserved: 0,
            connection: notice.connection(),
        }
    );
    assert_eq!(book.releasable_route(), Some(notice));
    book.release_route(notice)?;
    assert_eq!(book.available_routes(), 4);
    assert!(!book.has_work());
    Ok(())
}

#[test]
fn cid_lookup_preserves_original_routes_across_slot_reuse() -> Result<(), Error> {
    fn accept<'id>(
        book: &mut Book<'id, '_, '_, 2>,
        source: Neighbor<'id>,
        path: &[[u8; 32]; 2],
        cid: [u8; 32],
    ) -> Result<Route<'id>, Error> {
        let Event::Created { route, .. } =
            book.receive(source, create(path, cid), MonoInstant(0))?
        else {
            return Err(Error::Conflict);
        };
        emit(book, 0, &mut [0; 512])?;
        Ok(route)
    }

    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new()];
    let mut routes = [RouteSlot::<2>::new(); 3];
    let mut cid_order = [u32::MAX; 3];
    let mut endpoint_order = [u32::MAX; 3];
    let mut route_work = [Default::default(); 3];
    let mut bytes = [0; 512];
    let mut frames = [FrameSlot::new(&mut bytes)];
    let [remote, local] = [[1; 32], [2; 32]];
    let path = [remote, local];
    let now = MonoInstant(0);
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let source = book.neighbor_up(remote)?;
    book.neighbor_ready(source, true)?;
    let [high, middle, low, top] = [3, 2, 1, 4].map(|last| {
        let mut cid = [9; 32];
        cid[31] = last;
        cid
    });
    let high_route = accept(&mut book, source, &path, high)?;
    let old = accept(&mut book, source, &path, middle)?;
    let low_route = accept(&mut book, source, &path, low)?;

    let destroy = |connection| PeerMessage::ConnectionDestroy {
        reserved: 0,
        connection,
    };
    assert!(matches!(
        book.receive(source, destroy(middle), now)?,
        Event::Retired(route) if route == old
    ));
    assert_eq!(book.available_routes(), 0);
    assert!(matches!(
        book.receive(source, create(&path, middle), now)?,
        Event::Ignored
    ));
    book.release_route(old)?;

    let top_route = accept(&mut book, source, &path, top)?;
    for (cid, expected) in [(high, high_route), (low, low_route), (top, top_route)] {
        assert!(matches!(
            book.receive(source, create(&path, cid), now)?,
            Event::Duplicate { route, .. } if route == expected
        ));
        emit(&mut book, 0, &mut [0; 512])?;
    }
    assert!(matches!(
        book.receive(source, destroy(top), now)?,
        Event::Retired(route) if route == top_route
    ));
    book.release_route(top_route)?;
    let replacement = accept(&mut book, source, &path, middle)?;
    assert_ne!(replacement, old);
    assert!(matches!(book.route_info(old), Err(Error::StaleGeneration)));
    assert!(matches!(
        book.receive(source, destroy(middle), now)?,
        Event::Retired(route) if route == replacement
    ));
    Ok(())
}

#[test]
fn local_create_retries_and_reverse_ack_share_the_original_deadline() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 1];
    let mut routes = [RouteSlot::<3>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut origins = [];
    let mut buffers = [[0; 512]; 4];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        [1; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits {
            retry_micros: 2,
            ..Limits::default()
        },
    )?;
    let relay = book.neighbor_up([2; 32])?;
    book.neighbor_ready(relay, true)?;
    let destination = [3; 32];
    let path = [[1; 32], [2; 32], destination];
    let cid = [4; 32];
    let deadline = MonoInstant(8);
    let opened = book.open_with_deadline(
        PathPeers::new(&path),
        cid,
        Authentication::Unsigned,
        MonoInstant(1),
        Some(deadline),
    )?;
    assert_eq!(relay_gauges(&book), (0, 0));
    let mut wire = [0; 512];
    emit(&mut book, 1, &mut wire)?;
    book.tick(MonoInstant(4))?;
    let retry = book.next_frame().ok_or(Error::NotReady)?.frame;
    assert_eq!(book.create_deadline(retry)?, Some(deadline));
    assert!(book.has_endpoint_path(destination));
    assert!(!book.has_ready_endpoint_path(destination));
    assert!(matches!(
        book.receive(
            relay,
            PeerMessage::ConnectionCreateAck { reserved: 0, connection: cid },
            deadline,
        )?,
        Event::Retired(route) if route == opened.route
    ));
    assert_eq!(book.frame_completion(retry)?.outcome, Outcome::Unsent);
    assert!(!book.has_endpoint_path(destination));
    Ok(())
}

#[test]
fn a_settled_create_leaves_only_the_other_original_cancellation_pending() -> Result<(), Error> {
    let now = MonoInstant(0);
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 2];
    let mut routes = [RouteSlot::<2>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut buffers = [[0; 512]; 2];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        [1; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let mut attempts = [None; 2];
    for (i, peer) in [[2; 32], [3; 32]].into_iter().enumerate() {
        let neighbor = book.neighbor_up(peer)?;
        book.neighbor_ready(neighbor, true)?;
        let route = book
            .open_with_deadline(
                PathPeers::new(&[[1; 32], peer]),
                peer,
                Authentication::Unsigned,
                now,
                Some(MonoInstant(10)),
            )?
            .route;
        let frame = book.next_frame().ok_or(Error::NotReady)?.frame;
        attempts[i] = Some(book.start(frame)?);
        book.close_route(route)?;
    }
    let [Some(first), Some(second)] = attempts else {
        return Err(Error::NotReady);
    };
    assert_eq!(book.settle(first, false, now)?.outcome, Outcome::Unsent);
    book.release_frame(first.frame())?;
    assert_eq!(book.take_create_cancellation()?, Some(second));
    assert_eq!(book.take_create_cancellation()?, None);
    assert_eq!(book.settle(second, false, now)?.outcome, Outcome::Unsent);
    Ok(())
}

#[test]
fn frame_pressure_cannot_hide_route_expiry_or_a_shorter_control_frame() -> Result<(), Error> {
    let now = MonoInstant(0);
    let [local, relay, remote] = [[1; 32], [2; 32], [3; 32]];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new()];
    let mut routes = [RouteSlot::<3>::new(); 3];
    let mut cid_order = [0; 3];
    let mut endpoint_order = [0; 3];
    let mut route_work = [RouteWorkSlot::new(); 3];
    let mut short = [0; CONNECTION_CONTROL_LEN];
    let mut long = [0; 256];
    let mut frames = [FrameSlot::new(&mut short), FrameSlot::new(&mut long)];
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits {
            retry_micros: 2,
            ..Limits::default()
        },
    )?;
    let neighbor = book.neighbor_up(relay)?;
    book.neighbor_ready(neighbor, true)?;
    let retry = book
        .open_with_deadline(
            PathPeers::new(&[local, relay, remote]),
            [1; 32],
            Authentication::Unsigned,
            now,
            Some(MonoInstant(8)),
        )?
        .route;
    let open_signing = |book: &mut Book<'_, '_, '_, 3>, cid, at| {
        book.open_with_deadline(
            PathPeers::new(&[local, relay]),
            [cid; 32],
            Authentication::Monotime(1),
            now,
            Some(MonoInstant(at)),
        )
        .map(|opened| opened.route.connection())
    };
    let later = open_signing(&mut book, 3, 6)?;
    let first = open_signing(&mut book, 2, 4)?;

    let initial = book.next_frame().ok_or(Error::NotReady)?.frame;
    let send = book.start(initial)?;
    book.exposed(send)?;
    assert_eq!(book.next_maintenance(), Some(MonoInstant(4)));
    assert_eq!(book.tick(MonoInstant(1))?, 0);
    book.settle(send, true, MonoInstant(1))?;
    book.neighbor_ready(neighbor, true)?;
    assert_eq!(book.next_maintenance(), Some(MonoInstant(3)));
    assert_eq!(book.tick(MonoInstant(3))?, 0);
    assert_eq!(book.next_maintenance(), Some(MonoInstant(4)));
    assert!(book.next_frame().is_none());

    assert_eq!(book.tick(MonoInstant(4))?, 1);
    let short_notice = book.next_frame().ok_or(Error::NotReady)?;
    assert!(matches!(PeerMessage::decode(short_notice.bytes)?,
        PeerMessage::ConnectionDestroy { connection, .. } if connection == first));
    assert_eq!(book.next_maintenance(), Some(MonoInstant(6)));
    assert_eq!(book.tick(MonoInstant(6))?, 1);
    assert_eq!(book.next_maintenance(), Some(MonoInstant(8)));
    assert_eq!(book.tick(MonoInstant(8))?, 1);
    assert_eq!(book.route_info(retry)?.phase, Phase::Retired);
    assert_eq!(book.next_maintenance(), None);

    book.release_frame(initial)?;
    assert_eq!(book.next_maintenance(), Some(MonoInstant(8)));
    let mut notices = [[0; 32]; 3];
    let mut wire = [0; 256];
    for cid in &mut notices {
        assert_eq!(book.tick(MonoInstant(8))?, 0);
        let (_, length) = emit(&mut book, 8, &mut wire)?;
        let PeerMessage::ConnectionDestroy { connection, .. } =
            PeerMessage::decode(&wire[..length])?
        else {
            return Err(Error::Malformed);
        };
        *cid = connection;
    }
    notices.sort_unstable();
    assert_eq!(notices, [retry.connection(), first, later]);
    assert_eq!(book.next_maintenance(), None);
    Ok(())
}

#[test]
fn lost_notice_recipient_releases_retired_route_even_with_full_pool() -> Result<(), Error> {
    let now = MonoInstant(0);
    let [local, busy, gone] = [[1; 32], [2; 32], [3; 32]];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 2];
    let mut routes = [RouteSlot::<2>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [RouteWorkSlot::new(); 2];
    let mut wire = [0; 256];
    let mut frames = [FrameSlot::new(&mut wire)];
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    book.neighbor_up(busy)?;
    let original = book.neighbor_up(gone)?;
    book.open(
        PathPeers::new(&[local, busy]),
        [4; 32],
        Authentication::Unsigned,
        now,
    )?;
    let retired = book
        .open(
            PathPeers::new(&[local, gone]),
            [5; 32],
            Authentication::Monotime(1),
            now,
        )?
        .route;
    book.close_route(retired)?;
    assert_eq!(book.next_maintenance(), None);
    assert_eq!(book.release_route(retired), Err(Error::WouldBlock));
    assert_eq!(book.neighbor_lost(original, now)?, 0);
    assert_eq!(book.releasable_route(), Some(retired));
    book.release_route(retired)?;
    assert_eq!(book.next_maintenance(), None);
    Ok(())
}

#[test]
fn whole_path_forwarding_requires_actual_adjacent_sources_and_checks_broken_direction()
-> Result<(), Error> {
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 4];
    let mut routes = [RouteSlot::<4>::new(); 4];
    let mut cid_order = [0; 4];
    let mut endpoint_order = [0; 4];
    let mut route_work = [Default::default(); 4];
    let mut origins = [OriginSlot::new(); 2];
    let mut buffers = [[0; 512]; 8];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        [2; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits {
            keepalive_micros: 10,
            ..Limits::default()
        },
    )?;
    let prev = book.neighbor_up([1; 32])?;
    let next = book.neighbor_up([3; 32])?;
    let stranger = book.neighbor_up([4; 32])?;
    for peer in [prev, next, stranger] {
        book.neighbor_ready(peer, true)?;
    }
    let looped = [[1; 32], [2; 32], [1; 32], [3; 32]];
    assert!(matches!(
        book.receive(prev, create(&looped, [9; 32]), MonoInstant(0)),
        Err(Error::Malformed)
    ));
    let missing = [[1; 32], [3; 32]];
    assert!(matches!(
        book.receive(prev, create(&missing, [9; 32]), MonoInstant(0)),
        Err(Error::Authentication)
    ));
    let path = [[1; 32], [2; 32], [3; 32]];
    assert!(matches!(
        book.receive(stranger, create(&path, [9; 32]), MonoInstant(0)),
        Err(Error::Authentication)
    ));
    assert!(book.next_frame().is_none());
    let missing_next = [[1; 32], [2; 32], [6; 32]];
    assert!(matches!(
        book.receive(prev, create(&missing_next, [8; 32]), MonoInstant(0))?,
        Event::Rejected { .. }
    ));
    assert_eq!(relay_gauges(&book), (0, 0));
    let mut wire = [0; 512];
    let (target, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(target, prev);
    assert_eq!(
        PeerMessage::decode(&wire[..length])?,
        PeerMessage::ConnectionBroken {
            reserved: 0,
            connection: [8; 32],
            peer1: [2; 32],
            peer2: [6; 32]
        }
    );
    let message = create(&path, [9; 32]);
    let Event::Created {
        route,
        reset: Reset::Absent,
    } = book.receive(prev, message, MonoInstant(0))?
    else {
        return Err(Error::Malformed);
    };
    assert_eq!(book.route_info(route)?.role, Role::Relay);
    assert_eq!(relay_gauges(&book), (1, 1));
    let (target, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(relay_gauges(&book), (1, 0));
    assert_eq!(target, next);
    assert_eq!(PeerMessage::decode(&wire[..length])?, message);
    let ack = PeerMessage::ConnectionCreateAck {
        reserved: 0,
        connection: [9; 32],
    };
    assert!(matches!(
        book.receive(prev, ack, MonoInstant(0)),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        book.receive(next, ack, MonoInstant(0))?,
        Event::Forwarded { .. }
    ));
    let (target, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(target, prev);
    assert_eq!(PeerMessage::decode(&wire[..length])?, ack);
    assert_eq!(book.route_info(route)?.phase, Phase::Ready);
    let broken = PeerMessage::ConnectionBroken {
        reserved: 0,
        connection: [9; 32],
        peer1: [2; 32],
        peer2: [3; 32],
    };
    assert!(matches!(
        book.receive(stranger, broken, MonoInstant(0)),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        book.receive(
            next,
            PeerMessage::ConnectionBroken {
                reserved: 0,
                connection: [9; 32],
                peer1: [1; 32],
                peer2: [2; 32]
            },
            MonoInstant(0)
        ),
        Err(Error::Authentication)
    ));
    assert_eq!(book.route_info(route)?.phase, Phase::Ready);
    assert!(matches!(
        book.receive(prev, message, MonoInstant(0))?,
        Event::Duplicate { .. }
    ));
    let canceled = book.next_frame().ok_or(Error::NotReady)?.frame;
    assert!(matches!(
        book.receive(next, broken, MonoInstant(0))?,
        Event::Forwarded { .. }
    ));
    assert_eq!(relay_gauges(&book), (0, 1));
    assert_eq!(book.frame_completion(canceled)?.outcome, Outcome::Unsent);
    assert_eq!(
        book.statistics().values()[Metric::RouteDestroyed as usize],
        1
    );
    book.release_frame(canceled)?;
    let (target, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(target, prev);
    assert_eq!(PeerMessage::decode(&wire[..length])?, broken);
    assert_eq!(book.route_info(route)?.phase, Phase::Retired);
    assert_eq!(relay_gauges(&book), (0, 0));
    assert_eq!(book.close_route(route), Err(Error::Closed));
    book.release_route(route)?;

    // A separate real relay path expires after three actual keepalive periods.
    let Event::Created { route: timed, .. } =
        book.receive(prev, create(&path, [10; 32]), MonoInstant(0))?
    else {
        return Err(Error::Malformed);
    };
    let _create = emit(&mut book, 0, &mut wire)?;
    assert_eq!(book.tick(MonoInstant(29))?, 0);
    assert_eq!(book.tick(MonoInstant(30))?, 1);
    assert_eq!(book.route_info(timed)?.phase, Phase::Retired);
    assert!(book.releasable_route().is_none());
    assert_eq!(relay_gauges(&book), (0, 2));
    for _ in 0..2 {
        let (_, length) = emit(&mut book, 30, &mut wire)?;
        assert_eq!(
            PeerMessage::decode(&wire[..length])?,
            PeerMessage::ConnectionBroken {
                reserved: 0,
                connection: [10; 32],
                peer1: [0; 32],
                peer2: [0; 32]
            }
        );
    }
    assert_eq!(book.releasable_route(), Some(timed));
    book.release_route(timed)?;

    let Event::Created { route: lost, .. } =
        book.receive(prev, create(&path, [11; 32]), MonoInstant(30))?
    else {
        return Err(Error::Malformed);
    };
    let lost_frame = book.next_frame().ok_or(Error::NotReady)?.frame;
    assert_eq!(relay_gauges(&book), (1, 1));
    assert_eq!(book.neighbor_lost(next, MonoInstant(30))?, 1);
    assert_eq!(relay_gauges(&book), (0, 0));
    assert_eq!(book.frame_completion(lost_frame)?.outcome, Outcome::Unsent);
    book.release_frame(lost_frame)?;
    book.tick(MonoInstant(30))?;
    assert_eq!(relay_gauges(&book), (0, 1));
    let (target, length) = emit(&mut book, 30, &mut wire)?;
    assert_eq!(target, prev);
    assert_eq!(
        PeerMessage::decode(&wire[..length])?,
        PeerMessage::ConnectionBroken {
            reserved: 0,
            connection: [11; 32],
            peer1: [2; 32],
            peer2: [3; 32]
        }
    );
    book.release_route(lost)?;
    assert_eq!(relay_gauges(&book), (0, 0));
    Ok(())
}

#[test]
fn first_incoming_create_preview_preserves_the_original_book() -> Result<(), Error> {
    let signer = gnunet_eddsa::EddsaPrivateKey::from_seed([11; 32]);
    let other_signer = gnunet_eddsa::EddsaPrivateKey::from_seed([12; 32]);
    let origin = *signer.public_key().as_bytes();
    let other_origin = *other_signer.public_key().as_bytes();
    let local = [4; 32];
    let hop = [3; 32];
    let cid = [9; 32];
    let path = [origin, hop, local];
    let forwarded = [origin, hop, local, [5; 32]];
    let looped = [origin, hop, origin, local];
    let other_path = [other_origin, hop, local];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 2];
    let mut routes = [RouteSlot::<4>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut origins = [OriginSlot::restored(origin, 10)];
    let mut bytes = [0; 512];
    let mut frames = [FrameSlot::new(&mut bytes)];
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits::default(),
    )?;
    let previous = book.neighbor_up(hop)?;
    let wrong = book.neighbor_up([5; 32])?;
    let unsigned = create(&path, cid);
    assert_eq!(
        book.validate_incoming_create(wrong, unsigned),
        Err(Error::Authentication)
    );
    assert_eq!(
        book.validate_incoming_create(previous, create(&forwarded, cid)),
        Err(Error::Authentication)
    );
    assert_eq!(
        book.validate_incoming_create(previous, create(&looped, cid)),
        Err(Error::Malformed)
    );
    // The inbound CORE generation is live even while its outbound side is busy.
    assert!(!book.neighbor_is_ready(previous)?);
    let inspected = book.validate_incoming_create(previous, unsigned)?;
    assert_eq!(inspected.origin(), origin);
    assert_eq!(inspected.connection(), cid);
    assert_eq!(inspected.reset(), IncomingReset::Absent);

    let valid = signed_create(&path, cid, 11, &signer)?;
    let old = signed_create(&path, cid, 10, &signer)?;
    let forged = signed_create(&path, cid, 10, &other_signer)?;
    let unrecordable = signed_create(&other_path, cid, 11, &other_signer)?;
    assert_eq!(
        book.validate_incoming_create(previous, valid)?.reset(),
        IncomingReset::Fresh(NonZeroU64::new(11).ok_or(Error::Conflict)?)
    );
    assert_eq!(
        book.validate_incoming_create(previous, old)?.reset(),
        IncomingReset::Replayed
    );
    assert_eq!(
        book.validate_incoming_create(previous, forged),
        Err(Error::Authentication)
    );
    assert_eq!(
        book.validate_incoming_create(previous, unrecordable),
        Err(Error::Capacity)
    );
    assert_eq!(book.observed_monotime(origin), Some(10));
    assert!(!book.has_work());

    assert!(matches!(
        book.receive(previous, unsigned, MonoInstant(0))?,
        Event::Created {
            reset: Reset::Absent,
            ..
        }
    ));
    assert_eq!(
        book.validate_incoming_create(previous, valid),
        Err(Error::Conflict)
    );
    assert_eq!(
        book.validate_incoming_create(previous, create(&path, [8; 32])),
        Err(Error::Capacity)
    );
    book.neighbor_lost(wrong, MonoInstant(0))?;
    assert_eq!(
        book.validate_incoming_create(wrong, unsigned),
        Err(Error::StaleGeneration)
    );
    Ok(())
}

#[test]
fn monotime_signature_verification_precedes_origin_observation_and_replay_cannot_reset()
-> Result<(), Error> {
    let key = gnunet_eddsa::EddsaPrivateKey::from_seed([11; 32]);
    let origin = *key.public_key().as_bytes();
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 3];
    let mut routes = [RouteSlot::<4>::new(); 4];
    let mut cid_order = [0; 4];
    let mut endpoint_order = [0; 4];
    let mut route_work = [Default::default(); 4];
    let mut origins = [OriginSlot::restored(origin, 10), OriginSlot::new()];
    let mut buffer = [0; 512];
    let mut frames = [FrameSlot::new(&mut buffer)];
    let mut book = Book::new(
        &mut instance,
        [4; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits::default(),
    )?;
    let previous = book.neighbor_up([3; 32])?;
    let other_previous = book.neighbor_up([5; 32])?;
    book.neighbor_ready(previous, true)?;
    book.neighbor_ready(other_previous, true)?;
    let path = [origin, [3; 32], [4; 32]];
    let forged = PeerMessage::ConnectionCreate {
        options_bytes: [2, 0, 0, 0],
        has_monotime_bytes: [1, 0, 0, 0],
        monotime: u64::MAX,
        monotime_signature: [0; 64],
        connection: [9; 32],
        path: PathPeers::new(&path),
    };
    assert!(matches!(
        book.receive(previous, forged, MonoInstant(0)),
        Err(Error::Authentication)
    ));
    assert_eq!(book.observed_monotime(origin), Some(10));
    assert!(book.next_frame().is_none());
    let valid = signed_create(&path, [9; 32], 11, &key)?;
    assert!(matches!(
        book.receive_with_resets(previous, valid, MonoInstant(0), |_| Err(Error::Storage)),
        Err(Error::Storage)
    ));
    assert_eq!(book.observed_monotime(origin), Some(10));
    assert!(!book.has_endpoint_path(origin));
    assert!(book.next_frame().is_none());
    assert!(book.completion().is_none());
    let Event::Created { route, reset } =
        book.receive_with_resets(previous, valid, MonoInstant(0), |actual| {
            assert_eq!(actual.local(), [4; 32]);
            assert_eq!(actual.origin(), origin);
            assert_eq!(actual.monotime().get(), 11);
            Ok(())
        })?
    else {
        return Err(Error::Malformed);
    };
    let Reset::Fresh(proof) = reset else {
        return Err(Error::Authentication);
    };
    assert_eq!(proof.origin(), origin);
    assert_eq!(proof.monotime(), 11);
    assert_eq!(proof.authority(), book.reset_authority());
    assert_eq!(proof.authority().local(), [4; 32]);
    assert_eq!(book.observed_monotime(origin), Some(11));
    assert_eq!(book.route_info(route)?.phase, Phase::AckPending);
    let mut wire = [0; 512];
    let (target, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(target, previous);
    assert_eq!(
        PeerMessage::decode(&wire[..length])?,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [9; 32]
        }
    );
    assert_eq!(book.route_info(route)?.phase, Phase::Ready);
    let duplicate = signed_create(&path, [9; 32], 10, &key)?;
    assert!(matches!(
        book.receive(previous, duplicate, MonoInstant(0))?,
        Event::Duplicate {
            reset: Reset::Replayed,
            ..
        }
    ));
    assert_eq!(book.observed_monotime(origin), Some(11));
    let _ack = emit(&mut book, 0, &mut wire)?;
    let other_path = [origin, [5; 32], [4; 32]];
    let old = signed_create(&other_path, [10; 32], 9, &key)?;
    // A replayed timestamp is denied reset authority; normal route establishment
    // is separate, just as unsigned CREATE is legal in the current protocol.
    assert!(matches!(
        book.receive_with_resets(other_previous, old, MonoInstant(0), |_| {
            Err(Error::Conflict)
        })?,
        Event::Created {
            reset: Reset::Replayed,
            ..
        }
    ));
    assert_eq!(book.observed_monotime(origin), Some(11));
    let _ack = emit(&mut book, 0, &mut wire)?;
    let newer = signed_create(&path, [9; 32], 12, &key)?;
    assert!(matches!(
        book.receive_with_resets(previous, newer, MonoInstant(0), |_| Err(
            Error::OutcomeUnknown
        )),
        Err(Error::OutcomeUnknown)
    ));
    assert_eq!(book.observed_monotime(origin), Some(11));
    assert!(book.next_frame().is_none());
    assert!(book.completion().is_none());
    assert!(matches!(
        book.receive_with_resets(previous, newer, MonoInstant(0), |_| Err(Error::Conflict)),
        Err(Error::OutcomeUnknown)
    ));
    Ok(())
}

#[test]
fn async_pils_signature_completion_is_bound_to_original_identity_route_and_purpose()
-> Result<(), Error> {
    let key = gnunet_eddsa::EddsaPrivateKey::from_seed([7; 32]);
    let local = *key.public_key().as_bytes();
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 2];
    let mut routes = [RouteSlot::<4>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut origins = [OriginSlot::new(); 2];
    let mut buffers = [[0; 512]; 4];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits::default(),
    )?;
    let next = book.neighbor_up([3; 32])?;
    book.neighbor_ready(next, true)?;
    let path = [local, [3; 32], [4; 32]];
    let opened = book.open(
        PathPeers::new(&path),
        [9; 32],
        Authentication::Monotime(42),
        MonoInstant(0),
    )?;
    let request = opened.sign.ok_or(Error::NotReady)?;
    assert_eq!(book.route_info(opened.route)?.phase, Phase::Signing);
    assert!(book.next_frame().is_none());
    let mut purpose = [0; 16];
    request.purpose(&mut purpose)?;
    assert_eq!(ConnectionInitiatorPurpose::decode(&purpose)?.monotime, 42);
    let signature = *key.sign(CONNECTION_INITIATOR_PURPOSE, &purpose)?.as_bytes();
    assert_eq!(
        book.signed(request, [9; 32], signature, MonoInstant(0)),
        Err(Error::Authentication)
    );
    let frame = book.signed(request, local, signature, MonoInstant(0))?;
    assert_eq!(
        book.signed(request, local, signature, MonoInstant(0)),
        Err(Error::StaleGeneration)
    );
    assert_eq!(book.next_frame().ok_or(Error::NotReady)?.frame, frame);
    let mut wire = [0; 512];
    let (_, length) = emit(&mut book, 0, &mut wire)?;
    assert_eq!(
        PeerMessage::decode(&wire[..length])?,
        signed_create(&path, [9; 32], 42, &key)?
    );
    assert!(
        matches!(book.receive(next, PeerMessage::ConnectionCreateAck { reserved: 0, connection: [9; 32] }, MonoInstant(0))?, Event::Ready(route) if route == opened.route)
    );
    Ok(())
}

#[test]
fn actual_neighbor_loss_retires_original_attempt_and_late_sources_cannot_ready_reused_route_slot()
-> Result<(), Error> {
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 2];
    let mut routes = [RouteSlot::<4>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut origins = [OriginSlot::new(); 2];
    let mut buffers = [[0; 512]; 4];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        [1; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits::default(),
    )?;
    let old_neighbor = book.neighbor_up([2; 32])?;
    book.neighbor_ready(old_neighbor, true)?;
    let path = [[1; 32], [2; 32], [3; 32]];
    let old = book
        .open(
            PathPeers::new(&path),
            [9; 32],
            Authentication::Unsigned,
            MonoInstant(0),
        )?
        .route;
    let frame = book.next_frame().ok_or(Error::NotReady)?.frame;
    let pending = book.start(frame)?;
    book.exposed(pending)?;
    let Event::Rejected { reply } = book.receive(
        old_neighbor,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [12; 32],
        },
        MonoInstant(0),
    )?
    else {
        return Err(Error::NotReady);
    };
    // Original native CORE owner is physically stopped before this callback.
    assert_eq!(book.neighbor_lost(old_neighbor, MonoInstant(0))?, 1);
    let completion = book.frame_completion(frame)?;
    assert_eq!(completion.attempt, Some(pending));
    assert_eq!(completion.outcome, Outcome::Unknown);
    assert!(completion.exposed);
    assert_eq!(book.frame_completion(reply)?.outcome, Outcome::Unsent);
    assert_eq!(book.release_route(old), Err(Error::WouldBlock));
    book.release_frame(completion.frame)?;
    book.release_route(old)?;
    let current = book.neighbor_up([2; 32])?;
    book.neighbor_ready(current, true)?;
    assert_ne!(current, old_neighbor);
    assert_eq!(book.frame_completion(reply)?.neighbor, old_neighbor);
    assert_eq!(book.frame_completion(reply)?.route, None);
    book.release_frame(reply)?;
    let new = book
        .open(
            PathPeers::new(&path),
            [10; 32],
            Authentication::Unsigned,
            MonoInstant(0),
        )?
        .route;
    assert_ne!(new, old);
    assert_eq!(book.route_info(old), Err(Error::StaleGeneration));
    assert!(matches!(
        book.receive(
            old_neighbor,
            PeerMessage::ConnectionCreateAck {
                reserved: 0,
                connection: [10; 32]
            },
            MonoInstant(0)
        ),
        Err(Error::StaleGeneration)
    ));
    assert!(matches!(
        book.receive(
            current,
            PeerMessage::ConnectionCreateAck {
                reserved: 0,
                connection: [9; 32]
            },
            MonoInstant(0)
        )?,
        Event::Rejected { .. }
    ));
    assert!(matches!(
        book.receive(
            current,
            PeerMessage::ConnectionCreateAck {
                reserved: 0,
                connection: [10; 32]
            },
            MonoInstant(0)
        )?,
        Event::Ignored
    ));
    assert_eq!(book.route_info(new)?.phase, Phase::Opening);
    assert_eq!(
        book.settle(pending, false, MonoInstant(0)),
        Err(Error::StaleGeneration)
    );
    let mut wire = [0; 512];
    let (_, length) = emit(&mut book, 0, &mut wire)?;
    assert!(matches!(
        PeerMessage::decode(&wire[..length])?,
        PeerMessage::ConnectionCreate { connection, .. } if connection == [10; 32]
    ));
    let _old_ack_broken = emit(&mut book, 0, &mut wire)?;
    assert!(
        matches!(book.receive(current, PeerMessage::ConnectionCreateAck { reserved: 0, connection: [10; 32] }, MonoInstant(0))?, Event::Ready(route) if route == new)
    );
    assert_eq!(book.select([3; 32]), Some(new));
    Ok(())
}

#[test]
fn observed_credit_waits_for_the_original_send_to_settle() -> Result<(), Error> {
    let now = MonoInstant(0);
    let local = [1; 32];
    let remote = [2; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 1];
    let mut routes = [RouteSlot::<2>::new(); 2];
    let mut cid_order = [0; 2];
    let mut endpoint_order = [0; 2];
    let mut route_work = [Default::default(); 2];
    let mut buffers = [[0; 256]; 2];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let adjacent = book.neighbor_up(remote)?;
    book.neighbor_ready(adjacent, true)?;
    let path = [local, remote];
    for cid in [[3; 32], [4; 32]] {
        book.open(PathPeers::new(&path), cid, Authentication::Unsigned, now)?;
    }
    let first = book.next_frame().ok_or(Error::NotReady)?.frame;
    let first_send = book.start(first)?;
    assert!(!book.neighbor_is_ready(adjacent)?);
    book.neighbor_ready(adjacent, true)?;
    assert!(book.neighbor_is_ready(adjacent)?);
    assert!(book.next_frame().is_none());
    assert_eq!(book.settle(first_send, true, now), Err(Error::NotReady));
    assert!(book.next_frame().is_none());

    book.exposed(first_send)?;
    book.settle(first_send, true, now)?;
    // The retained completion does not use the credit observed mid-send.
    let second = book.next_frame().ok_or(Error::NotReady)?.frame;
    assert_ne!(second, first);
    let second_send = book.start(second)?;
    book.settle(second_send, false, now)?;
    assert!(!book.neighbor_is_ready(adjacent)?);
    Ok(())
}

#[test]
fn dispatch_orders_eligible_neighbors_and_retains_out_of_order_completions() -> Result<(), Error> {
    use gnunet_wire::official::cadet_peer::{AX_HEADER_LEN, EncryptedBody, MIN_ENCRYPTED_BODY_LEN};

    fn forward<'id>(
        book: &mut Book<'id, '_, '_, 3>,
        source: Neighbor<'id>,
        message: PeerMessage<'_>,
    ) -> Result<Frame<'id>, Error> {
        match book.receive(source, message, MonoInstant(0))? {
            Event::Forwarded { frame, .. } => Ok(frame),
            _ => Err(Error::NotReady),
        }
    }

    let now = MonoInstant(0);
    let path = [[1; 32], [2; 32], [3; 32]];
    let connection = [9; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 8];
    let mut routes = [RouteSlot::<3>::new(); 1];
    let mut cid_order = [0; 1];
    let mut endpoint_order = [0; 1];
    let mut route_work = [Default::default(); 1];
    let mut buffers = [[0; 256]; 8];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        path[1],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let left = book.neighbor_up(path[0])?;
    let right = book.neighbor_up(path[2])?;
    book.neighbor_ready(left, true)?;
    book.neighbor_ready(right, true)?;
    book.receive(left, create(&path, connection), now)?;
    let mut wire = [0; 256];
    emit(&mut book, now.0, &mut wire)?;
    let kx = PeerMessage::KeyExchange {
        flags: 0,
        connection,
        ephemeral_key: [4; 32],
        ratchet_key: [5; 32],
    };
    let encrypted = PeerMessage::Encrypted {
        reserved: 0,
        connection,
        header_mac: [0; MAC_LEN],
        encrypted_header: [0; AX_HEADER_LEN],
        body: EncryptedBody::new(&[0; MIN_ENCRYPTED_BODY_LEN])?,
    };
    book.neighbor_ready(right, false)?;
    let right_first = forward(&mut book, left, kx)?;
    let left_data = forward(&mut book, right, encrypted)?;
    assert_eq!(
        book.next_frame().map(|queued| queued.frame),
        Some(left_data)
    );
    let right_data = forward(&mut book, left, encrypted)?;
    let left_control = forward(&mut book, right, kx)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(left_control));

    book.neighbor_ready(right, true)?;
    let right_middle = forward(&mut book, left, kx)?;
    let right_last = forward(&mut book, left, kx)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(right_first));
    assert_eq!(relay_gauges(&book), (1, 6));
    let active = book.start(right_middle)?;
    assert_eq!(relay_gauges(&book), (1, 5));
    book.neighbor_ready(right, true)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(left_control));
    book.settle(active, false, now)?;
    assert_eq!(relay_gauges(&book), (1, 5));
    assert_eq!(book.next_frame().map(|q| q.frame), Some(right_first));
    book.cancel_frame(right_first)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(left_control));
    book.cancel_frame(left_control)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(right_last));
    assert_eq!(relay_gauges(&book), (1, 3));

    assert_eq!(book.completion().map(|done| done.frame), Some(right_middle));
    book.release_frame(right_first)?;
    assert_eq!(book.completion().map(|done| done.frame), Some(right_middle));
    book.release_frame(right_middle)?;
    assert_eq!(book.completion().map(|done| done.frame), Some(left_control));
    book.release_frame(left_control)?;
    assert!(book.completion().is_none());
    assert_eq!(relay_gauges(&book), (1, 3));
    book.cancel_frame(right_last)?;
    assert_eq!(book.next_frame().map(|q| q.frame), Some(left_data));
    let (target, _) = emit(&mut book, now.0, &mut wire)?;
    assert_eq!(target, left);
    assert_eq!(book.next_frame().map(|q| q.frame), Some(right_data));
    Ok(())
}

#[test]
fn losing_and_reusing_a_neighbor_slot_keeps_other_ready_send_heads() -> Result<(), Error> {
    let now = MonoInstant(0);
    let local = [1; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 4];
    let mut routes = [RouteSlot::<2>::new(); 4];
    let mut cid_order = [0; 4];
    let mut endpoint_order = [0; 4];
    let mut route_work = [RouteWorkSlot::new(); 4];
    let mut buffers = [[0; 256]; 4];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let first_slot = book.neighbor_up([2; 32])?;
    let delayed = book.neighbor_up([3; 32])?;
    let second = book.neighbor_up([4; 32])?;
    let first = book.neighbor_up([5; 32])?;
    for neighbor in [first, second, delayed, first_slot] {
        let peer = neighbor.identity();
        book.neighbor_ready(neighbor, true)?;
        book.receive(neighbor, create(&[peer, local], peer), now)?;
    }
    let front = book.next_frame().ok_or(Error::NotReady)?;
    assert_eq!(front.neighbor, first);
    let first_frame = front.frame;
    book.neighbor_ready(delayed, false)?;
    assert_eq!(book.neighbor_lost(first_slot, now)?, 1);
    let replacement = book.neighbor_up(first_slot.identity())?;
    book.neighbor_ready(replacement, true)?;
    assert_eq!(
        book.neighbor_ready(first_slot, true),
        Err(Error::StaleGeneration)
    );
    assert_eq!(
        book.next_frame().map(|queued| queued.frame),
        Some(first_frame)
    );
    book.cancel_frame(first_frame)?;
    book.neighbor_ready(delayed, true)?;
    let mut wire = [0; 256];
    assert_eq!(emit(&mut book, now.0, &mut wire)?.0, second);
    assert_eq!(emit(&mut book, now.0, &mut wire)?.0, delayed);
    assert!(book.next_frame().is_none());
    Ok(())
}

#[test]
fn completed_frames_leave_send_credit_free_but_pin_the_original_route() -> Result<(), Error> {
    let now = MonoInstant(0);
    let local = [1; 32];
    let remote = [2; 32];
    let connection = [3; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 1];
    let mut routes = [RouteSlot::<2>::new(); 1];
    let mut cid_order = [0; 1];
    let mut endpoint_order = [0; 1];
    let mut route_work = [Default::default(); 1];
    let mut buffers = [[0; 256]; 4];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let adjacent = book.neighbor_up(remote)?;
    book.neighbor_ready(adjacent, true)?;
    let path = [local, remote];
    let route = book
        .open(
            PathPeers::new(&path),
            connection,
            Authentication::Unsigned,
            now,
        )?
        .route;
    let mut wire = [0; 256];
    emit(&mut book, now.0, &mut wire)?;
    book.receive(
        adjacent,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection,
        },
        now,
    )?;
    let packet = PeerMessage::KeyExchange {
        flags: 0,
        connection,
        ephemeral_key: [4; 32],
        ratchet_key: [5; 32],
    };
    let first = book.queue_payload(route, packet, now)?;
    assert_eq!(book.select(remote), None);
    book.cancel_frame(first)?;
    assert_eq!(book.select(remote), Some(route));
    assert_eq!(book.frame_completion(first)?.outcome, Outcome::Unsent);

    let second = book.queue_payload(route, packet, now)?;
    let active = book.start(second)?;
    assert!(!book.payload_capacity(route, 104)?);
    book.exposed(active)?;
    book.settle(active, true, now)?;
    assert!(book.payload_capacity(route, 104)?);
    book.neighbor_ready(adjacent, true)?;

    let last = book.queue_payload(route, packet, now)?;
    book.close_route(route)?;
    assert_eq!(book.frame_completion(last)?.outcome, Outcome::Unsent);
    book.tick(now)?;
    emit(&mut book, now.0, &mut wire)?;
    assert!(matches!(
        PeerMessage::decode(&wire[..CONNECTION_CONTROL_LEN])?,
        PeerMessage::ConnectionDestroy { connection: original, .. } if original == connection
    ));

    book.release_frame(second)?;
    assert_eq!(book.frame_route(first)?, Some(route));
    book.release_frame(first)?;
    assert_eq!(book.release_route(route), Err(Error::WouldBlock));
    assert_eq!(book.frame_completion(last)?.route, Some(route));
    book.release_frame(last)?;
    book.release_route(route)?;

    let replacement = book
        .open(
            PathPeers::new(&path),
            connection,
            Authentication::Unsigned,
            now,
        )?
        .route;
    assert_ne!(replacement, route);
    assert_eq!(book.frame_route(last), Err(Error::StaleGeneration));
    assert_eq!(book.release_route(route), Err(Error::StaleGeneration));
    assert_eq!(
        book.next_frame().and_then(|queued| queued.route),
        Some(replacement)
    );
    Ok(())
}

#[test]
fn mixed_frame_capacities_preserve_large_slots_and_restore_failed_reservations() -> Result<(), Error>
{
    use gnunet_wire::official::cadet_peer::{AX_HEADER_LEN, EncryptedBody};

    fn encrypted(connection: [u8; 32], body: &[u8]) -> Result<PeerMessage<'_>, Error> {
        Ok(PeerMessage::Encrypted {
            reserved: 0,
            connection,
            header_mac: [0; MAC_LEN],
            encrypted_header: [0; AX_HEADER_LEN],
            body: EncryptedBody::new(body)?,
        })
    }

    const MEDIUM_FRAME: usize = 300;
    const LARGE_FRAME: usize = 900;
    let now = MonoInstant(0);
    let path = [[1; 32], [2; 32]];
    let connection = [3; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 1];
    let mut routes = [RouteSlot::<2>::new(); 1];
    let mut cid_order = [0; 1];
    let mut endpoint_order = [0; 1];
    let mut route_work = [Default::default(); 1];
    let mut large = [0; 1024];
    let mut small = [0; 256];
    let mut medium = [0; 320];
    let mut frames = [
        FrameSlot::new(&mut large),
        FrameSlot::new(&mut small),
        FrameSlot::new(&mut medium),
    ];
    let mut book = Book::new(
        &mut instance,
        path[0],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let neighbor = book.neighbor_up(path[1])?;
    book.neighbor_ready(neighbor, true)?;
    let route = book
        .open(
            PathPeers::new(&path),
            connection,
            Authentication::Unsigned,
            now,
        )?
        .route;
    emit(&mut book, now.0, &mut [0; 256])?;
    book.receive(
        neighbor,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection,
        },
        now,
    )?;

    let medium_packet = encrypted(connection, &[0; MEDIUM_FRAME - ENCRYPTED_PREFIX])?;
    let medium_frame = book.queue_payload(route, medium_packet, now)?;
    assert_eq!(book.frame_bytes(medium_frame)?.len(), MEDIUM_FRAME);
    book.cancel_frame(medium_frame)?;
    assert!(book.payload_capacity(route, LARGE_FRAME)?);

    let Event::Rejected { reply } = book.receive(
        neighbor,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [4; 32],
        },
        now,
    )?
    else {
        return Err(Error::NotReady);
    };
    book.cancel_frame(reply)?;
    assert!(book.payload_capacity(route, LARGE_FRAME)?);
    let large_packet = encrypted(connection, &[0; LARGE_FRAME - ENCRYPTED_PREFIX])?;
    let large_frame = book.queue_payload(route, large_packet, now)?;
    book.cancel_frame(large_frame)?;
    assert!(!book.payload_capacity(route, MEDIUM_FRAME)?);

    book.release_frame(reply)?;
    assert!(book.payload_capacity(route, CONNECTION_CONTROL_LEN)?);
    assert!(!book.payload_capacity(route, MEDIUM_FRAME)?);
    book.release_frame(medium_frame)?;
    assert_eq!(book.frame_bytes(medium_frame), Err(Error::StaleGeneration));
    assert!(book.payload_capacity(route, MEDIUM_FRAME)?);

    assert_eq!(
        book.queue_encrypted(
            route,
            &path[1],
            now,
            MEDIUM_FRAME - ENCRYPTED_PREFIX - MAC_LEN,
            |bytes| {
                bytes.fill(0xff);
                Err(Error::Capacity)
            }
        ),
        Err(Error::Capacity)
    );
    let replacement = book.queue_payload(route, medium_packet, now)?;
    assert_ne!(replacement, medium_frame);
    assert_eq!(
        PeerMessage::decode(book.frame_bytes(replacement)?)?,
        medium_packet
    );
    assert_eq!(book.completion().map(|done| done.frame), Some(large_frame));
    Ok(())
}

#[test]
fn route_vacancy_reuses_the_lowest_slot_without_hiding_later_routes() -> Result<(), Error> {
    let now = MonoInstant(0);
    let local = [1; 32];
    let remote = [2; 32];
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 1];
    let mut routes = [RouteSlot::<2>::new(); 3];
    let mut cid_order = [0; 3];
    let mut endpoint_order = [0; 3];
    let mut route_work = [Default::default(); 3];
    let mut buffer = [0; 256];
    let mut frames = [FrameSlot::new(&mut buffer)];
    let mut book = Book::new(
        &mut instance,
        local,
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut [],
            frames: &mut frames,
        },
        now,
        Limits::default(),
    )?;
    let adjacent = book.neighbor_up(remote)?;
    book.neighbor_ready(adjacent, true)?;
    let path = [local, remote];
    let [first, middle, last] = [3, 4, 5].map(|tag| {
        book.open(
            PathPeers::new(&path),
            [tag; 32],
            Authentication::Monotime(1),
            now,
        )
        .map(|opened| opened.route)
    });
    let (first, middle, last) = (first?, middle?, last?);
    assert_eq!(book.available_routes(), 0);
    let mut wire = [0; 256];
    book.close_route(first)?;
    book.tick(now)?;
    emit(&mut book, now.0, &mut wire)?;
    book.release_route(first)?;
    assert!(book.retained_routes().eq([middle, last]));

    book.close_route(middle)?;
    book.tick(now)?;
    emit(&mut book, now.0, &mut wire)?;
    book.release_route(middle)?;
    assert_eq!(book.available_routes(), 2);
    assert!(book.retained_routes().eq([last]));

    let replacement = book
        .open(
            PathPeers::new(&path),
            middle.connection(),
            Authentication::Monotime(2),
            now,
        )?
        .route;
    let next = book
        .open(
            PathPeers::new(&path),
            first.connection(),
            Authentication::Monotime(2),
            now,
        )?
        .route;
    assert!(book.retained_routes().eq([replacement, next, last]));
    assert_eq!(book.route_info(middle), Err(Error::StaleGeneration));

    book.close_route(last)?;
    book.tick(now)?;
    emit(&mut book, now.0, &mut wire)?;
    book.release_route(last)?;
    assert_eq!(book.available_routes(), 1);
    assert!(book.retained_routes().eq([replacement, next]));
    Ok(())
}

#[test]
fn multipath_selection_requires_current_core_eligibility_and_preserves_other_route_on_loss()
-> Result<(), Error> {
    let mut instance = Instance::new();
    let mut neighbors = [NeighborSlot::new(); 3];
    let mut routes = [RouteSlot::<4>::new(); 4];
    let mut cid_order = [0; 4];
    let mut endpoint_order = [0; 4];
    let mut route_work = [Default::default(); 4];
    let mut origins = [OriginSlot::new(); 2];
    let mut buffers = [[0; 512]; 8];
    let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
    let mut book = Book::new(
        &mut instance,
        [1; 32],
        BookStorage {
            neighbors: &mut neighbors,
            routes: RouteStorage::new(
                &mut routes,
                &mut cid_order,
                &mut endpoint_order,
                &mut route_work,
            )?,
            origins: &mut origins,
            frames: &mut frames,
        },
        MonoInstant(0),
        Limits {
            keepalive_micros: 10,
            ..Limits::default()
        },
    )?;
    let first = book.neighbor_up([2; 32])?;
    let second = book.neighbor_up([3; 32])?;
    book.neighbor_ready(first, true)?;
    book.neighbor_ready(second, true)?;
    let path1 = [[1; 32], [2; 32], [4; 32]];
    let path2 = [[1; 32], [3; 32], [4; 32]];
    let route1 = book
        .open(
            PathPeers::new(&path1),
            [11; 32],
            Authentication::Unsigned,
            MonoInstant(0),
        )?
        .route;
    let route2 = book
        .open(
            PathPeers::new(&path2),
            [12; 32],
            Authentication::Unsigned,
            MonoInstant(0),
        )?
        .route;
    assert!(book.select([4; 32]).is_none());
    let mut wire = [0; 512];
    let _one = emit(&mut book, 0, &mut wire)?;
    let _two = emit(&mut book, 0, &mut wire)?;
    let _ready1 = book.receive(
        first,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [11; 32],
        },
        MonoInstant(0),
    )?;
    let _ready2 = book.receive(
        second,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [12; 32],
        },
        MonoInstant(0),
    )?;
    let incoming = PeerMessage::KeyExchange {
        flags: 1,
        connection: [12; 32],
        ephemeral_key: [7; 32],
        ratchet_key: [8; 32],
    };
    assert!(matches!(
        book.receive(first, incoming, MonoInstant(0)),
        Err(Error::Authentication)
    ));
    let Event::Endpoint(receipt) = book.receive(second, incoming, MonoInstant(0))? else {
        return Err(Error::Malformed);
    };
    assert_eq!(receipt.authority(), book.reset_authority());
    assert_eq!(receipt.route(), route2);
    assert_eq!(receipt.source(), second);
    assert_eq!(receipt.expected_peer(), [4; 32]);
    assert_eq!(receipt.message(), incoming);
    assert!(!receipt.implicit_ready());
    book.latency_observed(route1, 100)?;
    book.latency_observed(route2, 50)?;
    assert_eq!(book.select([4; 32]), Some(route2));
    book.neighbor_ready(second, false)?;
    assert_eq!(book.select([4; 32]), Some(route1));
    book.neighbor_ready(second, true)?;
    let packet = PeerMessage::KeyExchange {
        flags: 1,
        connection: [12; 32],
        ephemeral_key: [5; 32],
        ratchet_key: [6; 32],
    };
    let _retained = book.queue_payload(route2, packet, MonoInstant(0))?;
    assert_eq!(book.select([4; 32]), Some(route1));
    let queued = book.next_frame().ok_or(Error::NotReady)?.frame;
    assert!(!book.observe_output_capacity(OutputCapacity::Blocked));
    assert!(!book.neighbor_is_ready(first)?);
    assert_eq!(book.select([4; 32]), None);
    assert_eq!(book.keepalive_due(MonoInstant(10)), None);
    assert_eq!(book.next_keepalive_for([4; 32]), None);
    assert!(book.next_frame().is_none());
    assert_eq!(book.start(queued), Err(Error::WouldBlock));
    assert!(book.observe_output_capacity(OutputCapacity::Available));
    assert_eq!(book.select([4; 32]), Some(route1));
    assert_eq!(book.next_keepalive_for([4; 32]), Some(MonoInstant(10)));
    let (target, length) = emit(&mut book, 1, &mut wire)?;
    assert_eq!(target, second);
    assert_eq!(PeerMessage::decode(&wire[..length])?, packet);
    assert_eq!(book.neighbor_lost(second, MonoInstant(2))?, 1);
    assert_eq!(book.route_info(route1)?.phase, Phase::Ready);
    assert_eq!(book.route_info(route2)?.phase, Phase::Retired);
    assert_eq!(book.select([4; 32]), Some(route1));
    assert_eq!(book.keepalive_due(MonoInstant(10)), Some(route1));

    let third = book.neighbor_up([5; 32])?;
    book.neighbor_ready(third, true)?;
    let other = book
        .open(
            PathPeers::new(&[[1; 32], [5; 32]]),
            [13; 32],
            Authentication::Unsigned,
            MonoInstant(2),
        )?
        .route;
    let (target, _) = emit(&mut book, 2, &mut wire)?;
    assert_eq!(target, third);
    book.receive(
        third,
        PeerMessage::ConnectionCreateAck {
            reserved: 0,
            connection: [13; 32],
        },
        MonoInstant(2),
    )?;
    assert_eq!(book.keepalive_due(MonoInstant(12)), Some(route1));
    assert_eq!(
        book.keepalive_due_for([5; 32], MonoInstant(12)),
        Some(other)
    );
    assert!(book.keepalive_ready(other, MonoInstant(12)));
    book.neighbor_ready(third, false)?;
    assert!(book.has_endpoint_path([5; 32]));
    assert!(book.has_ready_endpoint_path([5; 32]));
    assert!(!book.keepalive_ready(other, MonoInstant(12)));
    assert_eq!(
        book.keepalive_due_for([4; 32], MonoInstant(12)),
        Some(route1)
    );
    book.neighbor_lost(third, MonoInstant(12))?;
    assert!(!book.has_endpoint_path([5; 32]));
    assert!(book.has_endpoint_path([4; 32]));

    assert_eq!(book.close_peer([4; 32])?, 1);
    assert!(!book.has_endpoint_path([4; 32]));
    assert!(book.peer_has_work([4; 32]));
    assert!(book.peer_has_work([5; 32]));
    book.release_route(other)?;
    book.release_route(route2)?;
    assert!(!book.peer_has_work([5; 32]));
    assert!(book.peer_has_work([4; 32]));
    book.tick(MonoInstant(12))?;
    let (target, _) = emit(&mut book, 12, &mut wire)?;
    assert_eq!(target, first);
    book.release_route(route1)?;
    assert!(!book.peer_has_work([4; 32]));

    let reopened = book.open(
        PathPeers::new(&[[1; 32], [2; 32]]),
        route1.connection(),
        Authentication::Monotime(1),
        MonoInstant(12),
    )?;
    assert_eq!(
        book.route_info(reopened.route)?.expected_peer,
        Some([2; 32])
    );
    assert!(book.has_endpoint_path([2; 32]));
    assert!(!book.peer_has_work([4; 32]));
    assert_eq!(book.route_info(route1), Err(Error::StaleGeneration));
    Ok(())
}
