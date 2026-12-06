//! Readiness and backpressure at the promoted socket boundary.

use super::*;
use std::task::{Wake, Waker};

#[derive(Default)]
struct Wakes(AtomicU64);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn promoted_socket_resumes_its_held_receipt_when_effect_room_returns() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let scratch = Scratch::new()?;
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        let (mut owner, _service) = owner(&local).await?;
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let sender = UdpSocket::bind(loopback).await?;
        let scan = DatagramSocket::adopt_scan(
            UdpSocket::bind(loopback).await?,
            &owner.sockets.defaults()[0],
        )?;
        let address = scan.local_address();
        let mut packets = Sender::new(
            remote.peer(),
            local.peer(),
            scan.layout(),
            TxPolicy::default(),
            100,
        )?;
        owner.sockets.enable_scans(sockets::Scans::new(2)?);
        let entry = owner.sockets.reserve_scan()?;
        let index = entry.index();
        entry.install(scan)?;

        // Park the new socket before starting any packet. Registration still
        // occupies an effect slot, so the first datagram cannot be admitted.
        poll_fn(|cx| {
            Poll::Ready(owner.poll_incoming(cx, &local, &mut journal, 100, &mut |_| Ok(1)))
        })
        .await?;
        let packet = packets.initial(
            &remote,
            &[0, 5, 0, 0, 0x81],
            10,
            100,
            &mut Random(&Cell::new(false)),
        )?;
        let _bytes = sender.send_to(packet.bytes(), address).await?;
        poll_fn(|cx| {
            if let Some(activity) =
                owner.poll_incoming(cx, &local, &mut journal, 100, &mut |_| Ok(1))?
            {
                return Poll::Ready(Err(
                    format!("received before effect room: {activity:?}").into()
                ));
            }
            let socket = owner.sockets.get(index).ok_or(Error::Stale)?;
            if let Some(backing) = socket.received_backing_bytes() {
                assert!(backing < packet.bytes().len() * 2);
                Poll::Ready(Ok::<(), Box<dyn std::error::Error>>(()))
            } else {
                Poll::Pending
            }
        })
        .await?;

        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let blocked = owner.poll_incoming(
            &mut Context::from_waker(&waker),
            &local,
            &mut journal,
            100,
            &mut |_| Ok(1),
        )?;
        check(blocked.is_none() && wakes.0.load(Ordering::Relaxed) == 0)?;
        check(journal.latest(remote.peer())?.is_none())?;

        drain(&mut owner).await?;
        let admitted = poll_fn(|cx| {
            Poll::Ready(owner.poll_incoming(cx, &local, &mut journal, 100, &mut |_| Ok(1)))
        })
        .await?;
        check(matches!(
            admitted,
            Some(Activity::Incoming { peer, source, .. })
                if peer == remote.peer() && source == sender.local_addr()?
        ))?;
        check(journal.latest(remote.peer())? == Some(10))
    })
    .await?
}
