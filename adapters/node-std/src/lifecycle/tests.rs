use super::*;

#[tokio::test(flavor = "current_thread")]
async fn active_driver_does_not_repoll_parked_services() -> io::Result<()> {
    let (release, mut wait) = tokio::sync::oneshot::channel();
    let polls = Cell::new(0);
    let parked = poll_fn(|context| {
        polls.set(polls.get() + 1);
        Pin::new(&mut wait).poll(context).map(|_| ())
    });
    let active = async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(polls.get(), 1);
        assert!(release.send(()).is_ok());
    };
    join_drivers([Box::pin(parked), Box::pin(active)])?.await;
    assert_eq!(polls.get(), 2);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn queued_early_exit_prevents_publication() -> Result<(), Box<dyn Error>> {
    let (phase, _) = watch::channel(Phase::START);
    let (send, events) = mpsc::channel(EVENT_CAPACITY);
    let peer = [1; 32];
    for (service, notice) in [
        (Service::Resolver, ReadyNotice::Local),
        (Service::Namecache, ReadyNotice::Local),
        (Service::Pils, ReadyNotice::Peer(peer)),
        (Service::Transport, ReadyNotice::Peer(peer)),
        (Service::Nat, ReadyNotice::Local),
        (Service::Core, ReadyNotice::Peer(peer)),
        (Service::Nse, ReadyNotice::Peer(peer)),
        (Service::Topology, ReadyNotice::Peer(peer)),
        (Service::Dht, ReadyNotice::Peer(peer)),
        (
            Service::Tcp,
            ReadyNotice::Tcp {
                peer,
                endpoints: Vec::new(),
            },
        ),
        (
            Service::Udp,
            ReadyNotice::Udp {
                peer,
                endpoints: Vec::new(),
            },
        ),
        (Service::Cadet, ReadyNotice::Peer(peer)),
        (Service::Setu, ReadyNotice::Local),
        (Service::Revocation, ReadyNotice::Local),
        (Service::Gns, ReadyNotice::Local),
    ] {
        send.try_send(Notice::Ready { service, notice })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
    }
    for service in Service::ALL.into_iter().filter(|service| {
        !matches!(
            service,
            Service::Quic | Service::Http3 | Service::Unix | Service::Regex | Service::Vpn
        )
    }) {
        let result = if service == Service::Cadet {
            ChildExit::Finished {
                result: Ok(()),
                stopping: false,
            }
        } else {
            ChildExit::Skipped
        };
        send.try_send(Notice::Exited { service, result })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
    }

    let published = Cell::new(false);
    let result = supervise(
        phase,
        events,
        Instant::now() + std::time::Duration::from_secs(1),
        OptionalServices {
            tcp: true,
            udp: true,
            regex: false,
            vpn: false,
            quic: false,
            http3: false,
            unix: false,
        },
        std::future::pending(),
        |_| {
            published.set(true);
            Ok(())
        },
    )
    .await;
    if !published.get()
        && matches!(
            result,
            Err(Failure {
                cause: FailureCause::Service(ServiceFailure {
                    service: Service::Cadet,
                    ..
                }),
                ..
            })
        )
    {
        return Ok(());
    }
    Err(format!("queued service exit lost startup failure: {result:?}").into())
}

#[test]
fn name_resolution_waits_for_recovery_and_keeps_dependencies_during_stop() {
    let optional = OptionalServices {
        tcp: true,
        udp: true,
        regex: false,
        vpn: false,
        quic: false,
        http3: false,
        unix: false,
    };
    let mut progress = Progress::new(optional);
    for service in Service::ALL {
        if service.stage() < Stage::Revocation {
            progress.ready[service as usize] = true;
        }
    }
    assert!(progress.advance(Phase::START) == Phase::Starting(Stage::Revocation));
    progress.ready[Service::Revocation as usize] = true;
    assert!(progress.advance(Phase::START) == Phase::Starting(Stage::Resolution));

    assert!(progress.retire(Phase::STOP) == Phase::STOP);
    progress.exited[Service::Gns as usize] = true;
    assert!(progress.retire(Phase::STOP) == Phase::stopping(Stage::Revocation));
    progress.exited[Service::Revocation as usize] = true;
    assert!(progress.retire(Phase::STOP) == Phase::stopping(Stage::Setu));
}
