//! Real public CLIENT transport ownership over self-owned Unix/TCP sockets.
#![forbid(unsafe_code)]
#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use gnunet_client_host::Endpoint;
    use gnunet_client_host::channel::{Channel, ConnectionStep};
    use gnunet_client_host::resolution::{AddressLookup, ResolutionContext, ResolutionTimer};
    use gnunet_client_host::{ConnectionAttempt, EndpointSource, LiveConfiguration};
    use gnunet_service_runtime::{
        clock::{RuntimeClock, SystemClock},
        connection::{Connection, ConnectionLease},
        framing::{Accounting, Budget, Limits, ReadStep, ReceiveStorage},
    };
    use std::{
        future::{Future, poll_fn},
        io,
        net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6},
        pin::Pin,
        sync::Arc,
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    type Test = Result<(), Box<dyn std::error::Error>>;
    const GET: [u8; 8] = [0, 8, 0, 169, b's', 0, b'n', 0];
    const END: [u8; 4] = [0, 4, 0, 171];

    struct OneAddress {
        address: Option<SocketAddr>,
        delay_first_poll: bool,
    }
    struct Lease;
    impl ConnectionLease for Lease {}
    impl AddressLookup for OneAddress {
        fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<IpAddr>>> {
            if matches!(self.address, Some(SocketAddr::V6(v6)) if v6.scope_id() != 0 || v6.flowinfo() != 0)
            {
                return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
            }
            self.poll_socket_addr(cx)
                .map_ok(|address| address.map(|address| address.ip()))
        }

        fn poll_socket_addr(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<Option<SocketAddr>>> {
            if std::mem::take(&mut self.delay_first_poll) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Ok(self.address.take()))
        }

        fn address_effect_done(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn connected(self: Box<Self>) -> io::Result<Box<dyn ConnectionLease>> {
            Ok(Box::new(Lease))
        }
    }

    #[test]
    fn endpoint_replaces_only_the_port_of_a_scoped_ipv6_address() -> Test {
        let scoped = SocketAddrV6::new("fe80::12".parse()?, 123, 0x1234, 7);
        let mut lookup: Box<dyn AddressLookup> = Box::new(OneAddress {
            address: Some(scoped.into()),
            delay_first_poll: false,
        });
        let cx = &mut Context::from_waker(Waker::noop());
        let Poll::Ready(result) = lookup.poll_endpoint(cx, 443) else {
            return Err("expected the scoped resolver address".into());
        };
        let Some(SocketAddr::V6(address)) = result? else {
            return Err("native endpoint lost its IPv6 address".into());
        };
        assert_eq!(
            (
                address.ip(),
                address.flowinfo(),
                address.scope_id(),
                address.port()
            ),
            (scoped.ip(), scoped.flowinfo(), scoped.scope_id(), 443)
        );
        Ok(())
    }

    struct LoopbackResolution(Arc<dyn RuntimeClock>);
    impl ResolutionContext for LoopbackResolution {
        fn clock(&self) -> Arc<dyn RuntimeClock> {
            self.0.clone()
        }

        fn lookup(
            &self,
            hostname: &[u8],
            _: Duration,
        ) -> io::Result<Option<Box<dyn AddressLookup>>> {
            if hostname != b"127.0.0.1" {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "unexpected hostname",
                ));
            }
            Ok(Some(Box::new(OneAddress {
                address: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                delay_first_poll: true,
            })))
        }

        fn timer(&self, duration: Duration) -> io::Result<ResolutionTimer> {
            Ok(Box::pin(async move {
                tokio::time::sleep(duration).await;
                Ok(())
            }))
        }
    }

    #[test]
    fn pending_channel_keeps_its_original_receive_storage() -> Test {
        const FRAME_BYTES: u16 = 8192;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(3), async {
                    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    let mut config = gnunet_config::Configuration::default();
                    config.set_value(b"statistics", b"HOSTNAME", Some(b"127.0.0.1"))?;
                    config.set_value(
                        b"statistics",
                        b"PORT",
                        Some(listener.local_addr()?.port().to_string().as_bytes()),
                    )?;
                    let source = EndpointSource::fixed_configuration(
                        &config,
                        b"statistics",
                        Arc::new(LoopbackResolution(Arc::new(SystemClock))),
                    )?;
                    let len = usize::from(FRAME_BYTES);
                    let mut channel = Channel::<()>::new(
                        source,
                        Limits {
                            frame_bytes: len,
                            ordinary: Budget {
                                frames: 1,
                                bytes: len,
                            },
                            reserved: Budget::default(),
                            accounting: Accounting::Retained,
                            io_slice_bytes: len,
                        },
                    )?;
                    assert!(
                        channel
                            .poll_connect_with_receive_storage(
                                &mut Context::from_waker(Waker::noop()),
                                ReceiveStorage::TransferLarge,
                            )
                            .is_pending()
                    );
                    assert!(matches!(
                        poll_fn(|cx| channel.poll_connect(cx)).await?,
                        ConnectionStep::Attached
                    ));

                    let (mut peer, _) = listener.accept().await?;
                    let mut sent = vec![b'n'; len];
                    sent[..2].copy_from_slice(&FRAME_BYTES.to_be_bytes());
                    sent[2..6].copy_from_slice(&GET[2..6]);
                    sent[len - 1] = 0;
                    peer.write_all(&sent).await?;
                    let framed = channel.framing_mut().ok_or("missing attached framing")?;
                    loop {
                        match poll_fn(|cx| framed.poll_read(cx)).await? {
                            ReadStep::Progress { complete: true, .. } => break,
                            ReadStep::Progress { .. } => {}
                            ReadStep::Eof => return Err("frame was truncated".into()),
                        }
                    }
                    let received = framed.take_large_frame().ok_or("lost transfer policy")?;
                    assert_eq!(received.bytes(), sent.as_slice());
                    Ok(())
                })
                .await?
            })
    }

    #[test]
    fn grouped_sources_keep_one_coherent_selection_and_owned_copies_can_change() -> Test {
        let mut original = gnunet_config::Configuration::default();
        original.set_value(b"arm", b"HOSTNAME", Some(b"original"))?;
        original.set_value(b"statistics", b"HOSTNAME", Some(b"original"))?;
        let live = LiveConfiguration::new(original);
        let resolution = Arc::new(LoopbackResolution(Arc::new(SystemClock)));
        let arm = EndpointSource::live(live.clone(), b"arm", resolution.clone());
        let statistics = EndpointSource::live(live.clone(), b"statistics", resolution);
        let [frozen_arm, frozen_statistics] = EndpointSource::snapshot_all([&arm, &statistics])?;

        let mut replacement = gnunet_config::Configuration::default();
        replacement.set_value(b"arm", b"HOSTNAME", Some(b"replacement"))?;
        replacement.set_value(b"statistics", b"HOSTNAME", Some(b"replacement"))?;
        live.replace(replacement)?;

        let mut arm_copy = frozen_arm
            .configuration_snapshot()?
            .ok_or("missing frozen arm")?;
        assert_eq!(
            arm_copy.get(b"arm", b"HOSTNAME"),
            Some(b"original".as_slice())
        );
        arm_copy.set_value(b"statistics", b"HOSTNAME", Some(b"changed copy"))?;
        let statistics_copy = frozen_statistics
            .configuration_snapshot()?
            .ok_or("missing frozen statistics")?;
        assert_eq!(
            statistics_copy.get(b"statistics", b"HOSTNAME"),
            Some(b"original".as_slice())
        );
        let current = statistics
            .configuration_snapshot()?
            .ok_or("missing live statistics")?;
        assert_eq!(
            current.get(b"statistics", b"HOSTNAME"),
            Some(b"replacement".as_slice())
        );
        Ok(())
    }

    struct Driver {
        attempt: Option<Pin<Box<ConnectionAttempt>>>,
        connection: Option<Connection>,
        tx: usize,
        rx: [u8; 4],
        used: usize,
    }
    impl Driver {
        fn new(attempt: ConnectionAttempt) -> Self {
            Self {
                attempt: Some(Box::pin(attempt)),
                connection: None,
                tx: 0,
                rx: [0xa5; 4],
                used: 0,
            }
        }
        fn poll_connect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.connection.is_some() {
                return Poll::Ready(Ok(()));
            }
            let result = self
                .attempt
                .as_mut()
                .ok_or(io::ErrorKind::NotConnected)?
                .as_mut()
                .poll(cx);
            match result {
                Poll::Pending => Poll::Pending,
                Poll::Ready(value) => {
                    self.connection = Some(value?);
                    self.attempt = None;
                    Poll::Ready(Ok(()))
                }
            }
        }
        fn poll(&mut self, cx: &mut Context<'_>, raw_write: bool) -> Poll<io::Result<()>> {
            match self.poll_connect(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            let stream = self
                .connection
                .as_mut()
                .ok_or(io::ErrorKind::NotConnected)?;
            if self.tx < GET.len() {
                let end = (self.tx + 1).min(GET.len());
                let result = if raw_write {
                    match stream.poll_write_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(result) => result?,
                    }
                    match stream.try_write(&GET[self.tx..end]) {
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                || error.kind() == io::ErrorKind::Interrupted =>
                        {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        value => Poll::Ready(value),
                    }
                } else {
                    Pin::new(&mut *stream).poll_write(cx, &GET[self.tx..end])
                };
                match result {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(value) => {
                        let n = value?;
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        self.tx += n;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
            if self.used < self.rx.len() {
                let mut buf = ReadBuf::new(&mut self.rx[self.used..self.used + 1]);
                match Pin::new(stream).poll_read(cx, &mut buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result?,
                }
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.used += buf.filled().len();
                if self.used < self.rx.len() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
            Poll::Ready(Ok(()))
        }
        async fn drive(&mut self, raw_write: bool) -> io::Result<()> {
            poll_fn(|cx| self.poll(cx, raw_write)).await
        }
    }
    async fn server(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        release: tokio::sync::oneshot::Receiver<()>,
    ) -> io::Result<()> {
        let mut get = [0; 8];
        stream.read_exact(&mut get).await?;
        assert_eq!(get, GET);
        stream.write_all(&END[..2]).await?;
        release.await.map_err(|_| io::ErrorKind::BrokenPipe)?;
        stream.write_all(&END[2..]).await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        Ok(())
    }
    async fn exercise(
        mut driver: Driver,
        release: tokio::sync::oneshot::Sender<()>,
        raw_write: bool,
        label: &str,
    ) -> Test {
        let pending = poll_fn(|cx| match driver.poll_connect(cx) {
            Poll::Pending => Poll::Ready(Ok(true)),
            Poll::Ready(result) => Poll::Ready(result.map(|_| false)),
        })
        .await?;
        let held = driver
            .attempt
            .as_ref()
            .map(|future| future.as_ref().get_ref() as *const ConnectionAttempt);
        let canceled = driver.drive(raw_write);
        drop(canceled);
        assert_eq!(
            held,
            driver
                .attempt
                .as_ref()
                .map(|future| future.as_ref().get_ref() as *const ConnectionAttempt)
        );
        tokio::time::timeout(
            Duration::from_secs(3),
            poll_fn(|cx| {
                let step = driver.poll(cx, raw_write);
                if let Poll::Ready(Err(error)) = step {
                    return Poll::Ready(Err(error));
                }
                if driver.used == 2 {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await??;
        assert_eq!(driver.tx, GET.len());
        assert_eq!(&driver.rx[..2], &END[..2]);
        assert!(
            tokio::time::timeout(Duration::from_millis(2), driver.drive(raw_write))
                .await
                .is_err()
        );
        assert_eq!(driver.used, 2);
        assert!(driver.connection.is_some());
        assert!(driver.attempt.is_none());
        release
            .send(())
            .map_err(|_| "server release receiver closed")?;
        tokio::time::timeout(Duration::from_secs(3), driver.drive(raw_write)).await??;
        assert_eq!(driver.used, 4);
        assert_eq!(driver.rx, END);
        drop(driver);
        let _observed_first_poll = (label, pending);
        Ok(())
    }
    #[cfg(unix)]
    struct SocketPath(std::path::PathBuf);
    #[cfg(unix)]
    impl Drop for SocketPath {
        fn drop(&mut self) {
            match std::fs::remove_file(&self.0) {
                Ok(()) | Err(_) => {}
            }
        }
    }
    #[test]
    #[cfg(unix)]
    fn public_unix_attempt_is_lazy_and_canceled_wait_retains_original_io() -> Test {
        fn traits<T: AsyncRead + AsyncWrite + Send + Unpin>() {}
        traits::<Connection>();
        fn future_traits<T: Future<Output = io::Result<Connection>> + Send + Unpin>() {}
        future_traits::<ConnectionAttempt>();
        let path =
            std::env::temp_dir().join(format!("gnunet-facade-review-{}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        let _owned_path = SocketPath(path.clone());
        listener.set_nonblocking(true)?;
        let endpoint = Endpoint::unix(path)?;
        let attempt = endpoint.attempt(0);
        assert_eq!(
            listener.accept().err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let listener = tokio::net::UnixListener::from_std(listener)?;
                let (send, receive) = tokio::sync::oneshot::channel();
                let peer = tokio::spawn(async move {
                    let (stream, _) = listener.accept().await?;
                    server(stream, receive).await
                });
                exercise(Driver::new(attempt), send, false, "Unix").await?;
                peer.await??;
                Ok::<(), Box<dyn std::error::Error>>(())
            })
    }
    #[test]
    fn fixed_tcp_selection_outlives_its_configuration() -> Test {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let mut config = gnunet_config::Configuration::new(Default::default());
        config.set_value(b"statistics", b"HOSTNAME", Some(b"127.0.0.1"))?;
        config.set_value(
            b"statistics",
            b"PORT",
            Some(listener.local_addr()?.port().to_string().as_bytes()),
        )?;
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let resolution = Arc::new(LoopbackResolution(clock.clone()));
        let source = EndpointSource::fixed_configuration(&config, b"statistics", resolution)?;
        assert!(Arc::ptr_eq(&clock, &source.clock()));
        drop(config);
        let attempt = source.resolve()?.attempt(1);
        assert_eq!(
            listener.accept().err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let (send, receive) = tokio::sync::oneshot::channel();
                let peer = tokio::spawn(async move {
                    let (stream, _) = listener.accept().await?;
                    server(stream, receive).await
                });
                exercise(Driver::new(attempt), send, true, "TCP").await?;
                peer.await??;
                Ok(())
            })
    }

    #[test]
    #[cfg(unix)]
    fn live_unix_retry_keeps_the_same_mq_tcp_selection() -> Test {
        fn configuration(
            path: &std::path::Path,
            port: u16,
        ) -> Result<gnunet_config::Configuration, gnunet_config::Error> {
            let project = Arc::new(gnunet_config::ProjectData::default());
            let installation =
                gnunet_config::Installation::from_locations(&project, &std::env::temp_dir(), None)?;
            let limits = gnunet_config::Limits {
                max_sections: 1,
                ..Default::default()
            };
            let mut config =
                gnunet_config::Configuration::with_installation(project, installation, limits)?;
            // Recreating installation defaults would fill the only section
            // slot before the service values could be read.
            assert!(config.remove_section(b"PATHS"));
            config.set_value(b"arm", b"HOSTNAME", Some(b"127.0.0.1"))?;
            config.set_value(b"arm", b"PORT", Some(port.to_string().as_bytes()))?;
            config.set_value(
                b"arm",
                b"UNIXPATH",
                Some(path.as_os_str().as_encoded_bytes()),
            )?;
            Ok(config)
        }

        let path =
            std::env::temp_dir().join(format!("gnunet-live-retry-{}.sock", std::process::id()));
        let old_path = path.with_extension("missing");
        let unix = std::os::unix::net::UnixListener::bind(&path)?;
        let _owned_path = SocketPath(path.clone());
        unix.set_nonblocking(true)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let unix = tokio::net::UnixListener::from_std(unix)?;
                let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let replacement = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let live =
                    LiveConfiguration::new(configuration(&old_path, tcp.local_addr()?.port())?);
                let selection = Endpoint::configuration_live(
                    live.clone(),
                    b"arm",
                    Arc::new(LoopbackResolution(Arc::new(SystemClock))),
                )?;
                live.replace(configuration(&path, replacement.local_addr()?.port())?)?;

                tokio::time::timeout(Duration::from_secs(3), async {
                    let connection = selection.attempt(1).await?;
                    drop(tcp.accept().await?);
                    drop(connection);
                    let connection = selection.attempt(2).await?;
                    drop(unix.accept().await?);
                    drop(connection);
                    Ok::<(), io::Error>(())
                })
                .await??;
                Ok(())
            })
    }
}
