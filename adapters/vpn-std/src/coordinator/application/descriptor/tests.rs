use super::*;
use crate::coordinator::provider::Application;
use std::{future::poll_fn, os::fd::AsFd, os::unix::net::UnixDatagram, task::Waker};

fn poll_packet(
    driver: &mut dyn Provider,
    cx: &mut Context<'_>,
    storage: &mut Vec<u8>,
) -> Poll<io::Result<Option<usize>>> {
    driver
        .poll_read(cx, ReadBuffer::new(storage, 1280))
        .map(|result| result.map(|packet| packet.map(|packet| packet.bytes().len())))
}

fn remove_route(
    source: &mut Application,
    controller: &Controller,
    cx: &mut Context<'_>,
    install: RouteRequest,
) -> io::Result<()> {
    let id = source.issue()?;
    source.driver.begin_route(RouteRequest {
        id,
        action: RouteAction::Remove,
        ..install
    })?;
    if !matches!(controller.next(Duration::ZERO), Some(Command::Route(request)) if request.id == id)
    {
        return Err(io::Error::other("missing original descriptor removal"));
    }
    controller.complete_route(RouteCompletion {
        id,
        outcome: RouteOutcome::Removed,
    })?;
    if !matches!(source.driver.poll_route(cx), Poll::Ready(RouteCompletion { id: actual, outcome: RouteOutcome::Removed }) if actual == id)
    {
        return Err(io::Error::other(
            "missing original descriptor removal receipt",
        ));
    }
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert original packet, fd, and route identities"
)]
fn original_descriptor_is_admitted_by_its_route_and_fenced_by_revocation() -> io::Result<()> {
    fn assert_send<T: Send>(_: &T) {}

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let maximum = NonZeroU16::new(68).ok_or(io::ErrorKind::InvalidInput)?;
            let (controller, mailbox) = channel(maximum)?;
            assert_send(&mailbox);
            let mut source = Application::new(mailbox)?;
            let (borrowed, platform) = UnixDatagram::pair()?;
            borrowed.set_nonblocking(true)?;
            platform.set_nonblocking(true)?;
            let id = source.issue()?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let route = RouteRequest {
                id,
                action: RouteAction::Install,
                ipv4: None,
                ipv6: None,
                mtu: u32::from(maximum.get()),
                deadline,
            };
            source.driver.begin_route(route)?;
            assert!(controller.installed(id, borrowed.as_fd()).is_err());
            assert!(matches!(controller.next(Duration::ZERO), Some(Command::Route(request)) if request.id == id));
            assert!(controller.installed(source.issue()?, borrowed.as_fd()).is_err());
            controller.installed(id, borrowed.as_fd())?;
            drop(borrowed);

            let mut cx = Context::from_waker(Waker::noop());
            let mut storage = Vec::new();
            assert!(poll_packet(&mut *source.driver, &mut cx, &mut storage).is_pending());
            assert!(matches!(
                source.driver.poll_route(&mut cx),
                Poll::Ready(RouteCompletion { id: original, outcome: RouteOutcome::Installed }) if original == id
            ));
            let mut overlong = [0; 69];
            overlong[0] = 0x45;
            overlong[3] = 68;
            assert_eq!(platform.send(&overlong)?, overlong.len());
            let rejected = tokio::time::timeout(
                Duration::from_secs(1),
                poll_fn(|cx| poll_packet(&mut *source.driver, cx, &mut storage)),
            ).await?;
            assert!(matches!(rejected, Err(error) if error.kind() == io::ErrorKind::InvalidData));

            let mut packet = [0; 20];
            packet[0] = 0x45;
            packet[3] = 20;
            let address = storage.as_ptr();
            for ttl in [64, 63] {
                packet[8] = ttl;
                assert_eq!(platform.send(&packet)?, packet.len());
                let delivered = tokio::time::timeout(
                    Duration::from_secs(1),
                    poll_fn(|cx| poll_packet(&mut *source.driver, cx, &mut storage)),
                ).await??;
                assert_eq!(delivered, Some(packet.len()));
                assert_eq!(&storage[..packet.len()], &packet);
                assert_eq!(storage.as_ptr(), address);
            }

            let sent = source.issue()?;
            source.driver.begin_write(PacketRequest { id: sent, deadline }, &packet)?;
            let receipt = tokio::time::timeout(Duration::from_secs(1), poll_fn(|cx| {
                source.driver.poll_write(cx)
            })).await?;
            assert!(matches!(receipt, PacketCompletion {id, outcome: PacketOutcome::Written { bytes }} if id == sent && bytes == 20));
            let mut received = [0; 20];
            assert_eq!(platform.recv(&mut received)?, packet.len());
            assert_eq!(received, packet);

            let cancelled = source.issue()?;
            let mut larger = [0; 40];
            larger[0] = 0x60;
            larger[7] = 61;
            source.driver.begin_write(PacketRequest { id: cancelled, deadline }, &larger)?;
            assert!(matches!(source.driver.cancel_write(cancelled), PacketOutcome::Unsent { error }
                if error.kind() == io::ErrorKind::Interrupted));
            let next = source.issue()?;
            packet[8] = 62;
            source.driver.begin_write(PacketRequest { id: next, deadline }, &packet)?;
            assert!(matches!(source.driver.cancel_write(cancelled), PacketOutcome::Unknown { exposed: false, .. }));
            let receipt = tokio::time::timeout(Duration::from_secs(1), poll_fn(|cx| {
                source.driver.poll_write(cx)
            })).await?;
            assert!(matches!(receipt, PacketCompletion { id, outcome: PacketOutcome::Written { bytes: 20 } } if id == next));
            let mut received = [0; 48];
            assert_eq!(platform.recv(&mut received)?, packet.len());
            assert_eq!(&received[..packet.len()], &packet);

            let stale = source.issue()?;
            source.driver.begin_write(PacketRequest { id: stale, deadline }, &packet)?;
            remove_route(&mut source, &controller, &mut cx, route)?;
            let (replacement, platform) = UnixDatagram::pair()?;
            replacement.set_nonblocking(true)?;
            platform.set_nonblocking(true)?;
            let route = RouteRequest { id: source.issue()?, ..route };
            source.driver.begin_route(route)?;
            assert!(matches!(controller.next(Duration::ZERO), Some(Command::Route(request)) if request.id == route.id));
            controller.installed(route.id, replacement.as_fd())?;
            drop(replacement);
            assert!(matches!(source.driver.poll_route(&mut cx), Poll::Ready(RouteCompletion { id, outcome: RouteOutcome::Installed }) if id == route.id));
            assert!(matches!(source.driver.poll_write(&mut cx), Poll::Ready(PacketCompletion { id, outcome: PacketOutcome::Unsent { error } })
                if id == stale && error.kind() == io::ErrorKind::Interrupted));
            assert!(matches!(platform.recv(&mut received), Err(error) if error.kind() == io::ErrorKind::WouldBlock));

            let fenced = source.issue()?;
            source.driver.begin_write(PacketRequest { id: fenced, deadline }, &packet)?;
            controller.fence_packets();
            assert!(matches!(
                source.driver.poll_write(&mut cx),
                Poll::Ready(PacketCompletion { id, outcome: PacketOutcome::Unsent { error } })
                    if id == fenced && error.kind() == io::ErrorKind::Interrupted
            ));
            assert!(matches!(platform.recv(&mut received), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
            assert_eq!(platform.send(&packet)?, packet.len());
            assert!(poll_packet(&mut *source.driver, &mut cx, &mut storage).is_pending());
            assert!(source.driver.poll_route(&mut cx).is_pending());

            remove_route(&mut source, &controller, &mut cx, route)?;
            assert!(source.close().is_some_and(|outcome| outcome.routes_absent));
            Ok(())
        })
}

#[test]
fn partial_write_reports_exposure_without_a_suffix() {
    assert!(matches!(
        write_outcome(7, 20),
        PacketOutcome::Unknown { exposed: true, .. }
    ));
}
