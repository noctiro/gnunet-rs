//! Readiness after shared capacity and original peer transitions.

use super::*;
use std::{
    sync::Arc,
    task::{Context, Wake, Waker},
};
use tokio::sync::oneshot;

#[derive(Default)]
struct WakeCount(AtomicU64);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn retrying_a_waiting_peer_refreshes_its_readiness_without_core_input() -> Result<(), Failure> {
    let profile = async {
        const WAITING: PeerId = PeerId([3; 32]);
        let (socket, listener) = Socket::new()?;
        let (disconnect, proceed) = oneshot::channel();
        let service = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            init(&mut stream, REMOTE).await?;
            response(
                &mut stream,
                Response::Connected {
                    peer: WAITING,
                    class: PeerClass::ROUTER,
                },
            )
            .await?;
            proceed.await?;
            response(&mut stream, Response::Disconnected(REMOTE)).await?;
            assert_eq!(stream.read(&mut [0]).await?, 0);
            Ok::<_, Failure>(())
        });
        let source = native::EndpointSource::unix(socket.0.clone());
        let time = Timebase::new(source.clock())?;
        let mut book_instance = connection::Instance::new();
        let mut neighbors = [NeighborSlot::new(); 1];
        let mut routes = [RouteSlot::<2>::new(); 1];
        let mut by_connection = [0];
        let mut by_endpoint = [0];
        let mut route_work = [Default::default()];
        let mut origins = [OriginSlot::new()];
        let mut frame_bytes = [0; 512];
        let mut frames = [FrameSlot::new(&mut frame_bytes)];
        let mut book = Book::new(
            &mut book_instance,
            LOCAL.0,
            BookStorage {
                neighbors: &mut neighbors,
                routes: RouteStorage::new(
                    &mut routes,
                    &mut by_connection,
                    &mut by_endpoint,
                    &mut route_work,
                )?,
                origins: &mut origins,
                frames: &mut frames,
            },
            time.elapsed()?,
            connection::Limits::default(),
        )?;
        let mut core_instance = native::Instance::new();
        let mut peers = [PeerSlot::new(); 3];
        let mut sends = [SendSlot::new(); 1];
        let mut host = Bridge::<3, 1>::new(
            &mut core_instance,
            source,
            &book,
            &mut peers,
            &mut sends,
            bridge::Limits {
                core: native::Limits {
                    sends: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
            time,
        )?;
        let mut observe = Observe::default();
        loop {
            if let Step::Waiting { peer, reason, .. } =
                host.drive(&mut book, &mut observe, None).await?
            {
                assert_eq!(peer.identity(), WAITING);
                assert_eq!(reason, Some(Error::Capacity));
                break;
            }
        }
        disconnect.send(()).map_err(|()| "fixture stopped")?;
        loop {
            if let Step::Retired { peer, .. } = host.drive(&mut book, &mut observe, None).await? {
                assert_eq!(peer.identity(), REMOTE);
                break;
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            host.poll(&mut cx, &mut book, &mut observe, None)
                .is_pending()
        );
        assert_eq!(host.retry_neighbors(&mut book, &mut observe)?, 1);
        let neighbor = book
            .current_neighbor(WAITING.0)
            .ok_or("retry did not admit peer")?;
        assert!(book.neighbor_is_ready(neighbor)?);
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(
            host.poll(&mut cx, &mut book, &mut observe, None)
                .is_pending()
        );
        assert!(book.neighbor_is_ready(neighbor)?);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(
            host.poll(&mut cx, &mut book, &mut observe, None)
                .is_pending()
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        host.close(&mut book, &mut observe)?;
        service.await??;
        Ok::<_, Failure>(())
    };
    runtime()?.block_on(async { tokio::time::timeout(Duration::from_secs(5), profile).await? })
}

#[test]
fn shared_output_room_and_send_slots_reopen_without_another_peer_announcement()
-> Result<(), Failure> {
    let profile = async {
        const SECOND: PeerId = PeerId([3; 32]);
        const THIRD: PeerId = PeerId([4; 32]);
        let (socket, listener) = Socket::new()?;
        let (allow_ready, wait_ready) = oneshot::channel();
        let service = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            init(&mut stream, REMOTE).await?;
            for peer in [SECOND, THIRD] {
                response(
                    &mut stream,
                    Response::Connected {
                        peer,
                        class: PeerClass::ROUTER,
                    },
                )
                .await?;
            }
            let first = frame(&mut stream, None).await?;
            let Request::SendRequest {
                peer,
                request_id,
                size,
                ..
            } = Request::decode(&first)?
            else {
                return Err("missing first native request".into());
            };
            assert_eq!(peer, REMOTE);
            let second = frame(&mut stream, None).await?;
            assert!(matches!(
                Request::decode(&second)?,
                Request::SendRequest { peer: SECOND, .. }
            ));
            wait_ready.await?;
            response(
                &mut stream,
                Response::SendReady {
                    peer,
                    request_id,
                    size,
                },
            )
            .await?;
            assert!(matches!(
                Request::decode(&frame(&mut stream, None).await?)?,
                Request::Send { peer: REMOTE, .. }
            ));
            assert_eq!(stream.read(&mut [0]).await?, 0);
            Ok::<_, Failure>(())
        });

        let source = native::EndpointSource::unix(socket.0.clone());
        let time = Timebase::new(source.clock())?;
        let mut book_instance = connection::Instance::new();
        let mut neighbors = [NeighborSlot::new(); 3];
        let mut routes = [RouteSlot::<2>::new(); 3];
        let mut by_connection = [0; 3];
        let mut by_endpoint = [0; 3];
        let mut route_work = [Default::default(); 3];
        let mut origins = [OriginSlot::new()];
        let mut buffers = [[0; 512]; 3];
        let mut frames = buffers.each_mut().map(|bytes| FrameSlot::new(bytes));
        let mut book = Book::new(
            &mut book_instance,
            LOCAL.0,
            BookStorage {
                neighbors: &mut neighbors,
                routes: RouteStorage::new(
                    &mut routes,
                    &mut by_connection,
                    &mut by_endpoint,
                    &mut route_work,
                )?,
                origins: &mut origins,
                frames: &mut frames,
            },
            time.elapsed()?,
            connection::Limits::default(),
        )?;
        let mut core_instance = native::Instance::new();
        let mut peers = [PeerSlot::new(); 4];
        let mut sends = [SendSlot::new(); 2];
        let mut host = Bridge::<4, 2>::new(
            &mut core_instance,
            source,
            &book,
            &mut peers,
            &mut sends,
            bridge::Limits {
                core: native::Limits {
                    sends: 2,
                    output: gnunet_service_runtime::framing::Budget {
                        frames: 1,
                        bytes: native::Limits::default().output.bytes,
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            time.clone(),
        )?;
        let mut observe = Observe::default();
        while book.current_neighbor(THIRD.0).is_none() {
            host.drive(&mut book, &mut observe, None).await?;
        }
        let first = book
            .current_neighbor(REMOTE.0)
            .ok_or("missing first neighbor")?;
        let second = book
            .current_neighbor(SECOND.0)
            .ok_or("missing second neighbor")?;
        let third = book
            .current_neighbor(THIRD.0)
            .ok_or("missing third neighbor")?;
        for neighbor in [first, second, third] {
            assert!(book.neighbor_is_ready(neighbor)?);
            let id = neighbor.identity();
            book.open(
                PathPeers::new(&[LOCAL.0, id]),
                id,
                Authentication::Unsigned,
                time.elapsed()?,
            )?;
        }

        let Step::Started(first_send) = host.drive(&mut book, &mut observe, None).await? else {
            return Err("first neighbor did not start".into());
        };
        assert_eq!(first_send.source().neighbor(), first);
        assert!(!book.neighbor_is_ready(second)?);
        assert!(!book.neighbor_is_ready(third)?);
        assert!(book.next_frame().is_none());
        while !book.neighbor_is_ready(second)? {
            host.drive(&mut book, &mut observe, None).await?;
        }
        assert!(!book.neighbor_is_ready(first)?);
        assert!(book.neighbor_is_ready(third)?);

        let Step::Started(second_send) = host.drive(&mut book, &mut observe, None).await? else {
            return Err("second neighbor did not start after request output drained".into());
        };
        assert_eq!(second_send.source().neighbor(), second);
        while !matches!(
            host.drive(&mut book, &mut observe, None).await?,
            Step::Core(native::Progress::Activity { written_bytes, .. }) if written_bytes > 0
        ) {}
        assert!(!book.neighbor_is_ready(third)?);
        assert!(book.next_frame().is_none());

        allow_ready.send(()).map_err(|()| "fixture stopped")?;
        loop {
            let step = host.drive(&mut book, &mut observe, None).await?;
            if let Step::Finished {
                binding: Some(binding),
                ..
            } = step
            {
                assert_eq!(binding.send(), first_send.send());
                break;
            }
            assert!(!book.neighbor_is_ready(third)?);
        }
        assert!(book.neighbor_is_ready(first)?);
        assert!(!book.neighbor_is_ready(second)?);
        assert_eq!(book.next_frame().map(|next| next.neighbor), Some(third));

        host.close(&mut book, &mut observe)?;
        assert!(!book.neighbor_is_ready(third)?);
        assert!(book.next_frame().is_none());
        while !matches!(
            host.drive(&mut book, &mut observe, None).await?,
            Step::Core(native::Progress::Closed)
        ) {}
        service.await??;
        Ok::<_, Failure>(())
    };
    runtime()?.block_on(async { tokio::time::timeout(Duration::from_secs(5), profile).await? })
}
