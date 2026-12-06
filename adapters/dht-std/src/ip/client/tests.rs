use super::*;
use gnunet_service_runtime::network_change;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::{Wake, Waker},
};
use tokio::runtime::Builder;

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn failed_scan(_: Config, _: &[SocketAddr]) -> io::Result<addresses::Snapshot> {
    Err(io::Error::other("synthetic interface snapshot failure"))
}

fn unchanged_scan(_: Config, _: &[SocketAddr]) -> io::Result<addresses::Snapshot> {
    Ok(addresses::Snapshot::default())
}

#[test]
fn route_hints_refresh_and_rearm_before_the_periodic_scan() -> Result<(), Error> {
    Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(async {
            let (hint, changes) = network_change::channel();
            let instance = Instance::new();
            let config = Config::default();
            // Exercise the address owner without opening sockets or reading
            // the test host's interface inventory.
            let endpoint =
                PeerEndpoint::received("[fe80::1%4]:7777".parse().map_err(io::Error::other)?)?;
            let mut targets = Targets::new(config.targets)?;
            let index = targets.insert(&instance, PeerIdentity([2; 32]), endpoint)?;
            let scoped = targets.get(index).peer;
            assert!(targets.announce(index));
            let mut client = Client {
                instance: &instance,
                config,
                receive_pool: Rc::new(ReceivePool::new(NonZeroUsize::MIN)),
                identity: Some([1; 32]),
                changing: false,
                sockets: Vec::new(),
                bound: Vec::new(),
                targets,
                sends: SendQueue::new(config.sends, config.send_bytes)?,
                addresses: addresses::Snapshot::default(),
                address_revision: 1,
                addresses_current: true,
                address_changed: true,
                network_changes: changes,
                refresh: Box::pin(sleep_until(Instant::now() + SCAN_INTERVAL)),
                next_read: 0,
                send_first: true,
                packet: None,
                closing: false,
                closed: false,
            };
            let wake = Arc::new(WakeFlag::default());
            let waker = Waker::from(Arc::clone(&wake));
            let mut cx = Context::from_waker(&waker);
            let initial = client.address_revision();
            let send = client.send(scoped, &[0, 4, 0, 135], Instant::now() + SCAN_INTERVAL)?;
            assert!(client.poll_refresh_with(&mut cx, failed_scan)?.is_none());

            // A real hint wakes a parked owner. An unchanged scan keeps its
            // revision and arranges another turn to register the next hint.
            hint.notify();
            assert!(wake.0.swap(false, Ordering::Relaxed));
            assert!(client.poll_refresh_with(&mut cx, unchanged_scan)?.is_none());
            assert_eq!(client.address_revision(), initial);
            assert!(wake.0.swap(false, Ordering::Relaxed));
            assert!(client.poll_refresh_with(&mut cx, failed_scan)?.is_none());

            tokio::time::advance(Duration::from_secs(1)).await;
            hint.notify();
            assert!(wake.0.swap(false, Ordering::Relaxed));
            assert!(matches!(
                client.poll_refresh_with(&mut cx, failed_scan)?,
                Some(Event::AddressRefreshFailed(_))
            ));
            assert!(!client.addresses_current());
            assert_eq!(client.address_revision(), initial + 1);
            assert!(client.route_retired(scoped));
            assert!(matches!(
                client.poll_io(&mut cx),
                Poll::Ready(Ok(Event::Finished {
                    send: original,
                    peer,
                    outcome: Outcome::Disconnected(DisconnectReason::LinkChanged),
                    written: 0,
                    ..
                })) if original == send && peer == scoped
            ));
            assert!(matches!(
                client.poll_io(&mut cx),
                Poll::Ready(Ok(Event::Disconnected {
                    peer,
                    reason: DisconnectReason::LinkChanged,
                })) if peer == scoped
            ));

            // Losing the hint producer still leaves timed recovery active.
            drop(hint);
            tokio::time::advance(SCAN_INTERVAL).await;
            assert!(client.poll_refresh_with(&mut cx, unchanged_scan)?.is_none());
            assert!(client.addresses_current());
            assert!(matches!(
                client.poll_io(&mut cx),
                Poll::Ready(Ok(Event::AddressesChanged { revision })) if revision == initial + 2
            ));

            client.close();
            tokio::time::advance(SCAN_INTERVAL).await;
            assert!(client.poll_refresh_with(&mut cx, failed_scan)?.is_none());
            assert!(matches!(
                client.poll_io(&mut cx),
                Poll::Ready(Ok(Event::Closed))
            ));
            Ok(())
        })
}

#[test]
fn target_lookup_preserves_generation_order_and_rejects_stale_handles() -> Result<(), Error> {
    let instance = Instance::new();
    let other = Instance::new();
    let mut targets = Targets::new(2)?;
    let identity = PeerIdentity([2; 32]);
    let ipv6 = PeerEndpoint::received("[::1]:7777".parse().map_err(io::Error::other)?)?;
    let ipv4 = PeerEndpoint::received("127.0.0.1:7777".parse().map_err(io::Error::other)?)?;
    let [first_address, second_address] = [ipv4.max(ipv6), ipv4.min(ipv6)];
    let first_index = targets.insert(&instance, identity, first_address)?;
    let first = targets.get(first_index).peer;
    let second_index = targets.insert(&instance, identity, second_address)?;
    let second = targets.get(second_index).peer;
    assert_eq!(targets.find_generation(second), Ok(second_index));
    assert!(targets.find_generation(first)? > second_index);
    assert_eq!(targets.announce_next(), Some(first));
    assert_eq!(targets.announce_next(), Some(second));
    assert_eq!(targets.announce_next(), None);

    targets.retire(second_index, DisconnectReason::Evicted);
    targets.retire_where(DisconnectReason::IdentityChanged, |_| true);
    assert_eq!(
        targets.pop_retired(),
        Some((first, DisconnectReason::IdentityChanged))
    );
    assert_eq!(
        targets.pop_retired(),
        Some((second, DisconnectReason::Evicted))
    );
    assert_eq!(targets.pop_retired(), None);

    let index = targets.insert(&instance, identity, first_address)?;
    let replacement = targets.get(index).peer;
    assert_eq!(targets.find_generation(replacement), Ok(index));
    assert_eq!(targets.find_generation(first), Err(Fault::StaleGeneration));
    let same_number = Peer {
        instance: &other,
        ..replacement
    };
    assert_eq!(
        targets.find_generation(same_number),
        Err(Fault::StaleGeneration)
    );
    targets.retire(index, DisconnectReason::Closed);
    assert_eq!(targets.announce_next(), None);
    assert_eq!(
        targets.pop_retired(),
        Some((replacement, DisconnectReason::Closed))
    );
    Ok(())
}
