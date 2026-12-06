//! Original native deadlines and early cancellation of retired CREATEs.

use super::*;

#[test]
fn early_route_retirement_updates_the_deadline_of_the_original_send() -> Result<(), Failure> {
    let profile = async {
        const OTHER: PeerId = PeerId([3; 32]);
        let (socket, listener) = Socket::new()?;
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            init(&mut stream, REMOTE).await?;
            response(
                &mut stream,
                Response::Connected {
                    peer: OTHER,
                    class: PeerClass::ROUTER,
                },
            )
            .await?;
            // Drain requests but withhold READY so an early cancel returns each
            // original unsent payload without a completed write.
            while stream.read(&mut [0; 512]).await? != 0 {}
            Ok::<_, Failure>(())
        });

        let source = native::EndpointSource::unix(socket.0.clone());
        let time = Timebase::new(source.clock())?;
        let mut instance = connection::Instance::new();
        let mut neighbors = [NeighborSlot::new(); 2];
        let mut routes = [RouteSlot::<2>::new(); 3];
        let mut by_connection = [0; 3];
        let mut by_endpoint = [0; 3];
        let mut route_work = [Default::default(); 3];
        let mut frames = [[0; 512]; 3];
        let mut frames = frames.each_mut().map(|bytes| FrameSlot::new(bytes));
        let mut book = Book::new(
            &mut instance,
            LOCAL.0,
            BookStorage {
                neighbors: &mut neighbors,
                routes: RouteStorage::new(
                    &mut routes,
                    &mut by_connection,
                    &mut by_endpoint,
                    &mut route_work,
                )?,
                origins: &mut [],
                frames: &mut frames,
            },
            time.elapsed()?,
            connection::Limits::default(),
        )?;
        let mut core_instance = native::Instance::new();
        let mut peers = [PeerSlot::new(); 3];
        let mut sends = [SendSlot::new(); 2];
        let mut host = Bridge::<3, 2>::new(
            &mut core_instance,
            source,
            &book,
            &mut peers,
            &mut sends,
            bridge::Limits {
                core: native::Limits {
                    sends: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
            time.clone(),
        )?;
        let mut observe = Observe::default();
        while book.current_neighbor(OTHER.0).is_none() {
            host.drive(&mut book, &mut observe, None).await?;
        }

        let mut remaining = None;
        for (peer, cid, seconds) in [
            (REMOTE, [7; 32], 60),
            (OTHER, [8; 32], 40),
            (REMOTE, [9; 32], 20),
        ] {
            let now = time.elapsed()?;
            let deadline = now.after(gnunet_types::Duration(seconds * 1_000_000))?;
            let route = book
                .open_with_deadline(
                    PathPeers::new(&[LOCAL.0, peer.0]),
                    cid,
                    Authentication::Unsigned,
                    now,
                    Some(deadline),
                )?
                .route;
            let binding = loop {
                if let Step::Started(binding) = host.drive(&mut book, &mut observe, None).await? {
                    break binding;
                }
            };
            assert_eq!(binding.attempt().route(), Some(route));
            assert_eq!(host.next_deadline(), Some(deadline));
            // Hold the first send until the second supplies a smaller key. It
            // is then a non-root removal, followed by a reuse of the vacancy.
            let (cancel, expected) = match (peer, remaining.take()) {
                (REMOTE, None) => {
                    remaining = Some((route, binding, deadline));
                    continue;
                }
                (OTHER, Some(old)) => {
                    remaining = Some((route, binding, deadline));
                    (old, Some(deadline))
                }
                (REMOTE, Some(still_live)) => {
                    remaining = Some(still_live);
                    ((route, binding, deadline), Some(still_live.2))
                }
                _ => return Err("unexpected original send order".into()),
            };
            let (route, binding, expires) = cancel;
            assert!(time.elapsed()? < expires);
            book.close_route(route)?;
            assert!(matches!(
                host.drive(&mut book, &mut observe, None).await?,
                Step::SendExpired { binding: Some(actual), expires: original,
                    outcome: bridge::Expiration::Cancelled(done), .. }
                    if actual == binding && original == expires
                        && done.outcome == SendOutcome::CancelledBeforePayload
            ));
            assert_eq!(host.next_deadline(), expected);
        }
        let (route, binding, expires) = remaining.ok_or("missing retained send")?;
        book.close_route(route)?;
        assert!(matches!(
            host.drive(&mut book, &mut observe, None).await?,
            Step::SendExpired { binding: Some(actual), expires: original, .. }
                if actual == binding && original == expires
        ));
        assert_eq!(host.next_deadline(), None);
        assert_eq!(observe.exposed, 0);
        assert_eq!(observe.completed, 3);
        host.close(&mut book, &mut observe)?;
        fixture.await??;
        Ok::<_, Failure>(())
    };
    runtime()?.block_on(async { tokio::time::timeout(Duration::from_secs(5), profile).await? })
}
