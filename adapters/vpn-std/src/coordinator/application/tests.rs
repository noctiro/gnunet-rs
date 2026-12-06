use super::*;
use crate::coordinator::provider::Application;
use gnunet_vpn::{Address, Prefix};
use tokio::time::Instant;

fn route(id: RequestId, action: RouteAction) -> RouteRequest {
    RouteRequest {
        id,
        action,
        ipv4: Some(Prefix {
            network: Address::V4([10, 1, 2, 0]),
            bits: 24,
            interface: Address::V4([10, 1, 2, 1]),
        }),
        ipv6: None,
        mtu: 1280,
        deadline: Instant::now() + Duration::from_secs(1),
    }
}

#[test]
fn installed_route_controls_packet_admission_and_revocation() -> io::Result<()> {
    let budget = NonZeroU16::new(1280).ok_or(io::ErrorKind::InvalidInput)?;
    let (control, source) = channel(budget, NonZeroU16::MIN)?;
    let mut source = Application::new(source)?;
    let mut storage = Vec::new();
    let maximum = usize::from(budget.get());
    let mut context = Context::from_waker(Waker::noop());
    let id = source.issue()?;
    let mut bytes = [0; 20];
    bytes[0] = 0x45;
    bytes[3] = 20;
    assert_eq!(
        control.receive(&bytes).err().map(|e| e.kind()),
        Some(io::ErrorKind::NotConnected)
    );

    let original = route(id, RouteAction::Install);
    let oversized = RouteRequest {
        mtu: 1281,
        ..original
    };
    assert_eq!(
        source.driver.begin_route(oversized).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert!(control.next(Duration::ZERO).is_none());
    source.driver.begin_route(original)?;
    assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == id));
    control.complete_route(RouteCompletion {
        id,
        outcome: RouteOutcome::Installed,
    })?;
    assert!(control.receive(&bytes).is_err());
    assert!(matches!(
        source.driver.poll_route(&mut context),
        Poll::Ready(RouteCompletion { id: original, outcome: RouteOutcome::Installed }) if original == id
    ));

    control.receive(&bytes)?;
    assert_eq!(
        control.receive(&bytes).err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert!(matches!(
        source.driver.poll_read(&mut context, ReadBuffer::new(&mut storage, maximum)),
        Poll::Ready(Ok(Some(packet))) if packet.bytes() == bytes
    ));
    let first = storage.as_ptr();
    for ttl in [64, 63] {
        bytes[8] = ttl;
        control.receive(&bytes)?;
        assert!(matches!(
            source.driver.poll_read(&mut context, ReadBuffer::new(&mut storage, maximum)),
            Poll::Ready(Ok(Some(packet))) if packet.bytes() == bytes
        ));
    }
    assert_eq!(storage.as_ptr(), first);

    let packet_id = source.issue()?;
    let request = PacketRequest {
        id: packet_id,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    source.driver.begin_write(request, &bytes)?;
    assert!(matches!(
        control.next(Duration::ZERO),
        Some(Command::Write(packet)) if packet.request().id == packet_id && packet.bytes() == bytes
    ));
    assert!(matches!(
        source.driver.cancel_write(packet_id),
        PacketOutcome::Unknown { exposed: true, .. }
    ));
    assert_eq!(
        control.check_submission(packet_id).err().map(|e| e.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    control.complete_write(PacketCompletion {
        id: packet_id,
        outcome: PacketOutcome::Written { bytes: bytes.len() },
    })?;
    assert!(source.driver.poll_write(&mut context).is_pending());

    control.receive(&bytes)?;
    let queued = PacketRequest {
        id: source.issue()?,
        ..request
    };
    source.driver.begin_write(queued, &bytes)?;
    control.fence_packets();
    control.fence_packets();
    assert!(control.next(Duration::ZERO).is_none());
    assert_eq!(
        control.receive(&bytes).err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    let later = PacketRequest {
        id: source.issue()?,
        ..request
    };
    assert_eq!(
        source
            .driver
            .begin_write(later, &bytes)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert!(
        source
            .driver
            .poll_read(&mut context, ReadBuffer::new(&mut storage, maximum))
            .is_pending()
    );
    assert!(source.driver.poll_route(&mut context).is_pending());
    assert!(matches!(
        source.driver.poll_write(&mut context),
        Poll::Ready(PacketCompletion { id, outcome: PacketOutcome::Unsent { error } })
            if id == queued.id && error.kind() == io::ErrorKind::Interrupted
    ));

    control.revoke(CloseOutcome {
        routes_absent: true,
        error: None,
    });
    assert!(matches!(
        source.driver.poll_route(&mut context),
        Poll::Ready(RouteCompletion { id: original, outcome: RouteOutcome::Removed }) if original == id
    ));
    assert!(matches!(
        source
            .driver
            .poll_read(&mut context, ReadBuffer::new(&mut storage, maximum)),
        Poll::Ready(Ok(None))
    ));
    assert!(source.close().is_some_and(|outcome| outcome.routes_absent));
    assert!(matches!(
        control.next(Duration::ZERO),
        Some(Command::Closed)
    ));
    Ok(())
}

#[test]
fn cancelled_claim_cannot_be_overtaken_by_removal() -> io::Result<()> {
    let budget = NonZeroU16::new(1280).ok_or(io::ErrorKind::InvalidInput)?;
    let (control, source) = channel(budget, NonZeroU16::MIN)?;
    let mut source = Application::new(source)?;
    let install = source.issue()?;
    let remove = route(source.issue()?, RouteAction::Remove);
    source
        .driver
        .begin_route(route(install, RouteAction::Install))?;
    assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == install));
    control.fence_packets();
    assert!(matches!(
        source.driver.cancel_route(install),
        RouteOutcome::Failed {
            routes_absent: false,
            ..
        }
    ));
    assert_eq!(
        source.driver.begin_route(remove).err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert_eq!(
        control.complete_route(RouteCompletion {
            id: install,
            outcome: RouteOutcome::Installed,
        })?,
        RouteSettlement::Retired
    );
    source.driver.begin_route(remove)?;
    assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == remove.id));
    control.complete_route(RouteCompletion {
        id: remove.id,
        outcome: RouteOutcome::Removed,
    })?;
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        source.driver.poll_route(&mut context),
        Poll::Ready(RouteCompletion { id, outcome: RouteOutcome::Removed }) if id == remove.id
    ));
    assert!(source.close().is_some_and(|outcome| outcome.routes_absent));
    Ok(())
}

#[test]
fn route_submission_checks_the_original_deadline_without_fencing_removal() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(async {
            let budget = NonZeroU16::new(1280).ok_or(io::ErrorKind::InvalidInput)?;
            let (control, source) = channel(budget, NonZeroU16::MIN)?;
            let mut source = Application::new(source)?;
            let mut context = Context::from_waker(Waker::noop());
            let install = route(source.issue()?, RouteAction::Install);
            let other = source.issue()?;
            source.driver.begin_route(install)?;
            assert_eq!(
                control.check_submission(install.id).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );
            assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == install.id));
            assert_eq!(
                control.check_submission(other).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );
            let last_tick = Duration::from_nanos(1);
            tokio::time::advance(install.deadline - Instant::now() - last_tick).await;
            control.check_submission(install.id)?;
            tokio::time::advance(last_tick).await;
            assert_eq!(
                control.check_submission(install.id).err().map(|e| e.kind()),
                Some(io::ErrorKind::TimedOut)
            );
            control.complete_route(RouteCompletion {
                id: install.id,
                outcome: RouteOutcome::Failed {
                    error: io::ErrorKind::TimedOut.into(),
                    routes_absent: true,
                },
            })?;
            assert!(matches!(
                source.driver.poll_route(&mut context),
                Poll::Ready(RouteCompletion {
                    id, outcome: RouteOutcome::Failed { routes_absent: true, .. }
                }) if id == install.id
            ));
            assert_eq!(
                control.check_submission(install.id).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );

            let late = route(source.issue()?, RouteAction::Install);
            source.driver.begin_route(late)?;
            assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == late.id));
            control.check_submission(late.id)?;
            tokio::time::advance(late.deadline - Instant::now()).await;
            assert_eq!(
                control.complete_route(RouteCompletion {
                    id: late.id,
                    outcome: RouteOutcome::Installed,
                })?,
                RouteSettlement::Retired
            );
            assert!(matches!(
                source.driver.poll_route(&mut context),
                Poll::Ready(RouteCompletion {
                    id, outcome: RouteOutcome::Failed { error, routes_absent: false }
                }) if id == late.id && error.kind() == io::ErrorKind::TimedOut
            ));

            let remove = route(source.issue()?, RouteAction::Remove);
            source.driver.begin_route(remove)?;
            assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == remove.id));
            tokio::time::advance(remove.deadline - Instant::now()).await;
            source.driver.cancel_route(remove.id);
            control.fence_packets();
            control.check_submission(remove.id)?;
            control.complete_route(RouteCompletion {
                id: remove.id,
                outcome: RouteOutcome::Removed,
            })?;
            assert!(source.close().is_some_and(|outcome| outcome.routes_absent));
            Ok(())
        })
}

#[test]
fn write_submission_checks_the_original_deadline_and_fence() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(async {
            let budget = NonZeroU16::new(1280).ok_or(io::ErrorKind::InvalidInput)?;
            let (control, source) = channel(budget, NonZeroU16::MIN)?;
            let mut source = Application::new(source)?;
            let mut context = Context::from_waker(Waker::noop());
            let install = route(source.issue()?, RouteAction::Install);
            source.driver.begin_route(install)?;
            assert!(matches!(control.next(Duration::ZERO), Some(Command::Route(r)) if r.id == install.id));
            control.check_submission(install.id)?;
            control.complete_route(RouteCompletion {
                id: install.id,
                outcome: RouteOutcome::Installed,
            })?;
            assert!(source.driver.poll_route(&mut context).is_ready());
            let mut bytes = [0; 20];
            bytes[0] = 0x45;
            bytes[3] = 20;

            let lifetime = Duration::from_secs(1);
            for error_kind in [io::ErrorKind::TimedOut, io::ErrorKind::Interrupted] {
                let id = source.issue()?;
                let deadline = Instant::now() + lifetime;
                source.driver.begin_write(PacketRequest { id, deadline }, &bytes)?;
                assert!(matches!(control.next(Duration::ZERO), Some(Command::Write(p)) if p.request().id == id));
                control.check_submission(id)?;
                if error_kind == io::ErrorKind::TimedOut {
                    tokio::time::advance(lifetime).await;
                } else {
                    control.fence_packets();
                }
                let error = control
                    .check_submission(id)
                    .err()
                    .ok_or_else(|| io::Error::other("retired packet was eligible for submission"))?;
                assert_eq!(error.kind(), error_kind);
                control.complete_write(PacketCompletion { id, outcome: PacketOutcome::Unsent { error } })?;
                assert!(matches!(
                    source.driver.poll_write(&mut context),
                    Poll::Ready(PacketCompletion { id: original, outcome: PacketOutcome::Unsent { error } })
                        if original == id && error.kind() == error_kind
                ));
            }
            Ok(())
        })
}
