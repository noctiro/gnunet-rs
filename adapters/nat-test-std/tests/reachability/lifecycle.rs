//! Terminal results release the active owner before returning to the caller.
use super::{
    Address, AddressChange, Arc, AsyncReadExt, AsyncWriteExt, Bounds, Duration, Failure, Fixture,
    Instance, Ipv4Addr, LOOPBACK, Limits, LoopbackResolution, Outcome, Progress, RawAddress,
    Request, SocketAddr, TcpListener, TcpStream, Test, Transport, UdpSocket, activity, nat,
    request, run, sources, test_request,
};

#[test]
fn reversal_finishes_only_on_the_registered_callback_and_releases_waiters() -> Result<(), Failure> {
    run(async {
        for protocol in [gnunet_nat::PortProtocol::Tcp, gnunet_nat::PortProtocol::Udp] {
            let server = TcpListener::bind((LOOPBACK, 0)).await?;
            let instance = Instance::new();
            let transport = Transport::Reversal { protocol };
            let mut fixture = Fixture::start(
                &instance,
                server.local_addr()?.port(),
                transport,
                Limits::default(),
            )
            .await?;
            fixture.notify(AddressChange::Add).await?;
            let (target, address) = fixture.written().await?;
            let request = test_request(&server, fixture.local_addr(), transport).await?;

            // Ordinary incoming traffic does not prove reversal on this binding.
            if protocol == gnunet_nat::PortProtocol::Tcp {
                TcpStream::connect(fixture.local_addr())
                    .await?
                    .write_all(&request.data)
                    .await?;
            } else {
                UdpSocket::bind((LOOPBACK, 0))
                    .await?
                    .send_to(&request.data, fixture.local_addr())
                    .await?;
            }
            let until = tokio::time::Instant::now() + Duration::from_millis(10);
            loop {
                match fixture.test.drive(Some(until)).await? {
                    Progress::WaitDeadline => break,
                    progress => activity(progress)?,
                }
            }
            let profile = fixture.test.profiles().response;
            let mut sockaddr = [0; 16];
            let port = u16::from_be_bytes(request.data);
            let len = Address::V4 {
                ip: LOOPBACK.octets(),
                port,
            }
            .encode(profile, &mut sockaddr)?;
            let mut frame = [0; 28];
            let len = nat::Response::Reverse {
                remote: RawAddress::decode(&sockaddr[..len], profile)?,
            }
            .encode(profile, &mut frame)?;
            fixture.nat.write_all(&frame[..len]).await?;
            let (observed, _) = fixture.observed().await?;
            assert_eq!(observed.transport(), transport);
            assert_eq!((observed.target(), observed.address()), (target, address));
            assert_eq!(observed.remote(), SocketAddr::from((LOOPBACK, port)));
            assert_eq!(fixture.resolution.clock.subscriptions(), 0);
            assert!(matches!(fixture.test.drive(None).await?, Progress::Closed));
        }
        Ok(())
    })
}

#[test]
fn cancelling_partial_tcp_releases_stream_listener_and_waiters() -> Result<(), Failure> {
    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let instance = Instance::new();
        let mut fixture = Fixture::start(
            &instance,
            server.local_addr()?.port(),
            Transport::Tcp,
            Limits::default(),
        )
        .await?;
        let mut partial = TcpStream::connect(fixture.local_addr()).await?;
        activity(fixture.test.drive(None).await?)?;
        partial.write_all(&[0]).await?;
        activity(fixture.test.drive(None).await?)?;
        assert!(fixture.resolution.clock.subscriptions() > 0);
        let end = fixture.test.cancel().ok_or("missing cancellation result")?;
        assert!(matches!(end.outcome, Outcome::Cancelled));
        assert!(matches!(
            end.registration.map(|end| end.source.cause),
            Some(gnunet_nat_client_host::Cause::Cancelled)
        ));
        assert_eq!(fixture.resolution.clock.subscriptions(), 0);
        assert_eq!(partial.read(&mut [0; 1]).await?, 0);
        assert_eq!(fixture.nat.read(&mut [0; 1]).await?, 0);
        assert!(fixture.test.cancel().is_none());
        assert!(matches!(fixture.test.drive(None).await?, Progress::Closed));
        Ok(())
    })
}

#[test]
fn timeout_releases_the_udp_binding_and_clock_with_a_retained_test() -> Result<(), Failure> {
    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let port = server.local_addr()?.port();
        let instance = Instance::new();
        let resolution = Arc::new(LoopbackResolution::new());
        let request = Request {
            bounds: Bounds::after(&*resolution.clock, Duration::from_millis(100))?,
            ..request(&*resolution.clock, Transport::Udp, 0)?
        };
        let mut test = Test::start(
            &instance,
            sources(&resolution, port, Some(port))?,
            request,
            Limits::default(),
        )
        .await?;
        assert!(resolution.clock.subscriptions() > 0);
        tokio::time::sleep_until(request.bounds.hard()).await;
        let Progress::Ended(end) = test.drive(None).await? else {
            return Err("missing timeout result".into());
        };
        assert!(matches!(end.outcome, Outcome::Timeout));
        assert_eq!(resolution.clock.subscriptions(), 0);
        let rebound = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, test.local_port())).await?;
        assert_eq!(rebound.local_addr()?.port(), test.local_port());
        assert!(matches!(test.drive(None).await?, Progress::Closed));
        Ok(())
    })
}

#[test]
fn clock_failure_during_a_test_remains_distinct_from_its_timeout() -> Result<(), Failure> {
    use gnunet_service_runtime::clock::BoundsError;

    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let port = server.local_addr()?.port();
        let instance = Instance::new();
        let resolution = Arc::new(LoopbackResolution::new());
        let mut test = Test::start(
            &instance,
            sources(&resolution, port, Some(port))?,
            request(&*resolution.clock, Transport::Udp, 0)?,
            Limits::default(),
        )
        .await?;
        resolution
            .clock
            .fail_sampling
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let Progress::Ended(end) = test.drive(None).await? else {
            return Err("expected a terminal clock failure".into());
        };
        let Outcome::Failed(error) = end.outcome else {
            return Err("expected the original clock error".into());
        };
        assert_eq!(
            error.downcast_ref(),
            Some(&BoundsError::Clock(gnunet_types::Error::Deadline)),
        );
        assert_eq!(resolution.clock.subscriptions(), 0);
        Ok(())
    })
}

#[test]
fn registration_loss_retires_the_submitted_target_and_releases_its_waiters() -> Result<(), Failure>
{
    run(async {
        let server = TcpListener::bind((LOOPBACK, 0)).await?;
        let instance = Instance::new();
        let mut fixture = Fixture::start(
            &instance,
            server.local_addr()?.port(),
            Transport::Udp,
            Limits::default(),
        )
        .await?;
        fixture.notify(AddressChange::Add).await?;
        let (target, address) = fixture.written().await?;
        fixture.nat.shutdown().await?;
        let end = loop {
            match fixture.test.drive(None).await? {
                Progress::Ended(end) => break end,
                progress => activity(progress)?,
            }
        };
        assert!(matches!(end.outcome, Outcome::Failed(_)));
        assert!(matches!(
            end.registration.map(|end| end.source.cause),
            Some(gnunet_nat_client_host::Cause::Eof)
        ));
        let [receipt] = end.targets.as_slice() else {
            return Err("missing submitted target".into());
        };
        assert_eq!((receipt.target, receipt.address), (target, address));
        assert!(receipt.written && receipt.retired);
        assert_eq!(fixture.resolution.clock.subscriptions(), 0);
        Ok(())
    })
}
