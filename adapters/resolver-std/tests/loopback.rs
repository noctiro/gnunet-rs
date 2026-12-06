//! Actual bounded Resolver Unix/TCP/UDP lifetime and interoperability tests.
#[path = "support/local.rs"]
mod local;
use gnunet_client::resolver::{Family, FamilyProfile, Request, Response, WireId};
use gnunet_dns::{AbsoluteTime, Idna};
use gnunet_idna::{Backend, NativeProfile, Workspace};
use gnunet_resolver_host::{
    DnsBackend, Host, HostSettings, HostStorage, Limits, Ports, Progress, UtcSource,
    storage::{Geometry, Store},
};
use gnunet_resolver_service_core::storage::Limits as CoreLimits;
use gnunet_service_runtime::local::Stream as UnixStream;
use gnunet_service_runtime::service::{Listener, ServiceOptions, ShutdownMode};
use gnunet_wire::official::{Frame, HEADER_LEN, MessageHeader};
use std::{
    future::{Future, poll_fn},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::Instant,
};
type E = Box<dyn std::error::Error>;
fn rt() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
fn utc() -> Result<AbsoluteTime, gnunet_types::Error> {
    Ok(AbsoluteTime::from_micros(1_000_000_000))
}
fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "gnunet-resolver-host-{}-{label}.sock",
        std::process::id()
    ))
}
macro_rules! setup {
    ($host:ident,$limits:expr,$slots:expr,$hosts:expr) => {
        setup!($host, $limits, $slots, $hosts, ServiceOptions::default());
    };
    ($host:ident,$limits:expr,$slots:expr,$hosts:expr,$options:expr) => {
        let g = Geometry {
            clients: 8,
            lookups: 16,
            hosts: 32,
            buckets: 1025,
            records: 128,
            effects: 128,
            byte_pool: 256 * 1024,
        };
        let mut backing = Store::new(g)?;
        let mut staging = Store::new(g)?;
        let storage = HostStorage {
            live: backing.buffers(),
            staging: staging.buffers(),
            limits: CoreLimits {
                max_name_bytes: 65535,
                max_record_bytes: 65535,
                cname_hops: 32,
            },
            epoch: 1,
        };
        let mut workspace = Workspace::new();
        let backend = Backend::new(
            &mut workspace,
            gnunet_idna::Limits::GNUNET,
            NativeProfile::Libunistring1_5Unicode18_0,
        );
        let mut $host = Host::<_, 4, 271, 8>::new(
            storage,
            &backend,
            HostSettings {
                ports: Ports {
                    epoch: Instant::now(),
                    utc: UtcSource::Sample(utc),
                    random_below: gnunet_resolver_host::system_random_below,
                },
                family: FamilyProfile::DARWIN,
                limits: $limits,
                service: $options,
                unix_access: Default::default(),
            },
            DnsBackend::Datagram {
                sockets: $slots,
                policy: Default::default(),
            },
        )?;
        $host.load_machine_bytes($hosts, b"")?;
    };
}
async fn driven<I: Idna, F: Future>(
    host: &mut Host<'_, '_, I, 4, 271, 8>,
    listeners: &[Listener<'_>],
    test: F,
) -> Result<F::Output, E> {
    let until = Instant::now() + Duration::from_secs(5);
    let mut h = std::pin::pin!(host.drive(listeners, Some(until), |_| {}));
    let mut t = std::pin::pin!(test);
    poll_fn(|cx| {
        if let Poll::Ready(v) = t.as_mut().poll(cx) {
            return Poll::Ready(Ok(v));
        }
        match h.as_mut().poll(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(Box::new(e) as E)),
            Poll::Ready(Ok(progress)) => Poll::Ready(Err(format!(
                "reactor returned {progress:?} before peer I/O"
            )
            .into())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[test]
fn datagram_host_refuses_unusable_core_storage_at_construction() -> Result<(), E> {
    use gnunet_resolver_host::HostError;
    use gnunet_types::Error;

    let geometry = Geometry {
        clients: 2,
        lookups: 4,
        hosts: 4,
        buckets: 17,
        records: 8,
        effects: 16,
        byte_pool: 16 * 1024,
    };
    let mut work = Workspace::new();
    let idna = Backend::new(
        &mut work,
        gnunet_idna::Limits::GNUNET,
        NativeProfile::Libunistring1_5Unicode18_0,
    );
    for (datagram_lanes, expected) in [(true, Error::Capacity), (false, Error::InvalidInput)] {
        let mut live = if datagram_lanes {
            Store::new(geometry)?
        } else {
            Store::new_system(geometry)?
        };
        let mut staging = Store::new(Geometry {
            clients: 1,
            ..geometry
        })?;
        let result = Host::<_, 4, 271, 8>::new(
            HostStorage {
                live: live.buffers(),
                staging: staging.buffers(),
                limits: CoreLimits {
                    max_name_bytes: 255,
                    max_record_bytes: 512,
                    cname_hops: 2,
                },
                epoch: 1,
            },
            &idna,
            HostSettings {
                ports: Ports {
                    epoch: Instant::now(),
                    utc: UtcSource::Sample(utc),
                    random_below: gnunet_resolver_host::system_random_below,
                },
                family: FamilyProfile::DARWIN,
                limits: Limits::default(),
                service: ServiceOptions::default(),
                unix_access: Default::default(),
            },
            DnsBackend::Datagram {
                sockets: 2,
                policy: Default::default(),
            },
        );
        assert!(matches!(result, Err(HostError::Core(error)) if error == expected));
    }
    Ok(())
}
async fn frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, E> {
    let mut header = [0; HEADER_LEN];
    stream.read_exact(&mut header).await?;
    let mut b = vec![0; MessageHeader::decode(&header)?.size()];
    b[..HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut b[HEADER_LEN..]).await?;
    Ok(b)
}
fn req(id: u32, f: Family, name: &[u8]) -> Result<Vec<u8>, gnunet_types::Error> {
    let r = Request::forward(WireId::from_native(id), f, name)?;
    let mut b = vec![0; r.encoded_len()?];
    r.encode(FamilyProfile::DARWIN, &mut b)?;
    Ok(b)
}
fn answer(q: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut b = q.to_vec();
    b[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    b[6..8].copy_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&[0xc0, 0x0c]);
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&3600u32.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}
fn data(b: &[u8]) -> Result<&[u8], gnunet_types::Error> {
    Ok(Response::decode(Frame::decode(b)?)?.payload())
}
fn name_wire(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in s.split(|b| *b == b'.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l)
    }
    v.push(0);
    v
}
#[test]
fn actual_unix_partial_io_and_cached_hosts_do_not_open_udp() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("partial");
        let listener = local::bind(&p)?;
        let l = Limits {
            // END fits only after the first address has partially drained.
            max_pending_bytes: 17,
            io_slice_bytes: 3,
            ..Limits::default()
        };
        setup!(host, l, 4, b"192.0.2.7 owned.example\n");
        driven(&mut host, &[Listener::Unix(&listener)], async {
            let mut s = UnixStream::connect(&p).await?;
            for b in req(7, Family::V4, b"owned.example")? {
                s.write_all(&[b]).await?;
            }
            let first = frame(&mut s).await?;
            assert_eq!(data(&first)?, [192, 0, 2, 7]);
            assert_eq!(&first[4..8], &7u32.to_ne_bytes());
            let end = frame(&mut s).await?;
            assert_eq!(&end[4..8], &7u32.to_ne_bytes());
            assert!(data(&end)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.report().queued_frames, 2);
        assert_eq!(host.report().udp_sends, 0);
        host.shutdown(ShutdownMode::Immediate)?;
        assert!(host.is_stopped());
        assert_eq!(host.connections(), 0);
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn actual_tcp_any_a_then_aaaa_and_native_unicode_question() -> Result<(), E> {
    rt()?.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(host, Limits::default(), 4, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        driven(&mut host, &[Listener::Tcp(&listener)], async {
            let mut s = TcpStream::connect(addr).await?;
            s.write_all(&req(9, Family::Any, "é.example".as_bytes())?)
                .await?;
            let mut q = [0; 512];
            let (n, peer) = udp.recv_from(&mut q).await?;
            assert!(q[..n].windows(7).any(|w| w == b"xn--9ca"));
            assert_eq!(&q[n - 4..n - 2], &1u16.to_be_bytes());
            udp.send_to(&answer(&q[..n], 1, &[192, 0, 2, 8]), peer)
                .await?;
            let (m, peer2) = udp.recv_from(&mut q).await?;
            assert_eq!(&q[m - 4..m - 2], &28u16.to_be_bytes());
            udp.send_to(&answer(&q[..m], 28, &Ipv6Addr::LOCALHOST.octets()), peer2)
                .await?;
            assert_eq!(data(&frame(&mut s).await?)?, Ipv6Addr::LOCALHOST.octets());
            assert_eq!(data(&frame(&mut s).await?)?, [192, 0, 2, 8]);
            assert!(data(&frame(&mut s).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.report().udp_sends, 2);
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        host.shutdown(ShutdownMode::Immediate)?;
        Ok(())
    })
}

#[test]
fn tcp_idle_expiry_renews_on_io_and_reopens_capacity() -> Result<(), E> {
    rt()?.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let port = Listener::Tcp(&listener);
        let connect = async || {
            let client = TcpStream::connect(address).await?;
            let accepted = poll_fn(|cx| port.poll_canonical_connection(cx)).await?;
            Ok::<_, E>((client, accepted))
        };
        let (mut active, first) = connect().await?;
        let (mut idle, second) = connect().await?;
        let (_rejected, excess) = connect().await?;
        let offset = Duration::from_secs(15);
        let limits = Limits {
            max_connections: 2,
            idle_timeout: 4 * offset,
            ..Limits::default()
        };
        // Freeze time only for admission and the timer-only drive. Real TCP
        // readiness must not race Tokio automatically jumping to the next timer.
        tokio::time::pause();
        setup!(host, limits, 4, b"192.0.2.7 owned.example\n");
        assert!(host.admit(first, |_| {})?);
        tokio::time::advance(offset).await;
        let idle_admitted = Instant::now();
        assert!(host.admit(second, |_| {})?);
        assert!(!host.admit(excess, |_| {})?);

        tokio::time::advance(offset).await;
        tokio::time::resume();
        let request = req(7, Family::V4, b"owned.example")?;
        active.write_all(&request).await?;
        driven(&mut host, &[], async {
            assert_eq!(data(&frame(&mut active).await?)?, [192, 0, 2, 7]);
            assert!(data(&frame(&mut active).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;

        // The original first deadline passes while both clients are still live.
        // Then only the unrefreshed client expires, without inbound traffic.
        tokio::time::pause();
        let idle_due = idle_admitted + limits.idle_timeout;
        assert_eq!(
            host.drive(&[], Some(idle_due - offset / 2), |_| {}).await?,
            Progress::WaitDeadline
        );
        assert_eq!(host.connections(), 2);
        assert_eq!(
            host.drive(&[], Some(idle_due + offset / 2), |_| {}).await?,
            Progress::WaitDeadline
        );
        assert_eq!(host.connections(), 1);
        assert_eq!(host.report().closed, 1);
        tokio::time::resume();
        let mut closed = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), idle.read(&mut closed)).await??,
            0
        );

        let (mut replacement, next) = connect().await?;
        assert!(host.admit(next, |_| {})?);
        replacement.write_all(&request).await?;
        driven(&mut host, &[], async {
            assert_eq!(data(&frame(&mut replacement).await?)?, [192, 0, 2, 7]);
            assert!(data(&frame(&mut replacement).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.report().admitted, 3);
        assert_eq!(host.report().rejected, 1);
        host.shutdown(ShutdownMode::Immediate)?;
        assert_eq!(host.report().closed, 3);
        Ok(())
    })
}

#[test]
fn actual_ipv6_dns_transport_ptr_and_wrong_id_malformed_are_nonterminal() -> Result<(), E> {
    rt()?.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let udp = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await?;
        setup!(host, Limits::default(), 4, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        driven(&mut host, &[Listener::Tcp(&listener)], async {
            let mut s = TcpStream::connect(address).await?;
            let r = Request::reverse(
                WireId::from_native(11),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            );
            let mut b = [0; 32];
            let n = r.encode(FamilyProfile::DARWIN, &mut b)?;
            s.write_all(&b[..n]).await?;
            let mut q = [0; 512];
            let (n, peer) = udp.recv_from(&mut q).await?;
            assert_eq!(&q[n - 4..n - 2], &12u16.to_be_bytes());
            let mut wrong = answer(&q[..n], 12, &name_wire(b"owned.example"));
            wrong[0] ^= 0x80;
            udp.send_to(&wrong, peer).await?;
            let mut malformed = answer(&q[..n], 12, &[0xc0]);
            malformed[6..8].copy_from_slice(&1u16.to_be_bytes());
            udp.send_to(&malformed, peer).await?;
            let mut impossible = q[..12].to_vec();
            impossible[4..6].copy_from_slice(&65535u16.to_be_bytes());
            udp.send_to(&impossible, peer).await?;
            udp.send_to(&answer(&q[..n], 12, &name_wire(b"owned.example")), peer)
                .await?;
            assert_eq!(data(&frame(&mut s).await?)?, b"owned.example\0");
            assert!(data(&frame(&mut s).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert!(host.report().malformed_dns >= 1);
        assert_eq!(host.report().dns_results, 2);
        host.shutdown(ShutdownMode::Immediate)?;
        Ok(())
    })
}
#[test]
fn actual_two_clients_duplicate_ids_malformed_isolation_and_eof_cancel() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("isolation");
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(host, Limits::default(), 4, b"192.0.2.5 hit.example\n");
        host.add_dns_endpoint(udp.local_addr()?)?;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            let mut bad = UnixStream::connect(&p).await?;
            let mut good = UnixStream::connect(&p).await?;
            bad.write_all(&[0, 4, 0, 4]).await?;
            let mut eof = [0];
            assert_eq!(bad.read(&mut eof).await?, 0);
            good.write_all(&req(3, Family::V4, b"hit.example")?).await?;
            good.write_all(&req(3, Family::V4, b"miss.example")?)
                .await?;
            assert_eq!(data(&frame(&mut good).await?)?, [192, 0, 2, 5]);
            assert!(data(&frame(&mut good).await?)?.is_empty());
            let mut q = [0; 512];
            let (_, _) = udp.recv_from(&mut q).await?;
            drop(good);
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok::<_, E>(())
        })
        .await??;
        host.drive(
            &[Listener::Unix(&listener)],
            Some(Instant::now() + Duration::from_millis(10)),
            |_| {},
        )
        .await?;
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        assert_eq!(host.connections(), 0);
        assert_eq!(host.report().admitted, 2);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn canceled_drive_retains_real_dns_owner_and_resumes_without_replay() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("resume");
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(host, Limits::default(), 4, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        host.set_search_domain(Some(b"owned.example"))?;
        let mut s = UnixStream::connect(&p).await?;
        s.write_all(&req(23, Family::V4, b"resume")?).await?;
        let mut q = [0; 512];
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        assert_eq!(&q[12..n], b"\x06resume\x05owned\x07example\0\0\x01\0\x01");
        assert!(matches!(
            host.set_search_domain(Some(b"replaced.example")),
            Err(gnunet_resolver_host::HostError::Core(
                gnunet_types::Error::Conflict
            ))
        ));
        assert_eq!(host.pending_lookups(), 1);
        assert_eq!(host.pending_stub_requests(), 1);
        assert_eq!(host.report().requests, 1);
        let cached = host.cached_udp_socket(0, gnunet_dnsstub_host::Family::V4);
        assert!(cached.is_some() || host.report().udp_sends == 1);
        udp.send_to(&answer(&q[..n], 1, &[192, 0, 2, 23]), peer)
            .await?;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            assert_eq!(data(&frame(&mut s).await?)?, [192, 0, 2, 23]);
            assert!(data(&frame(&mut s).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.report().requests, 1);
        assert_eq!(host.report().udp_sends, 1);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn actual_stub_eviction_detaches_old_owner_and_later_request_survives() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("eviction");
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(host, Limits::default(), 1, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        let mut first = UnixStream::connect(&p).await?;
        first
            .write_all(&req(1, Family::V4, b"first.example")?)
            .await?;
        let mut q = [0; 512];
        let (_, _) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let mut second = UnixStream::connect(&p).await?;
        second
            .write_all(&req(2, Family::V4, b"second.example")?)
            .await?;
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        assert_eq!(host.report().stub_evictions, 1);
        assert_eq!(host.pending_lookups(), 2);
        assert_eq!(host.pending_stub_requests(), 1);
        drop(first);
        host.drive(
            &[Listener::Unix(&listener)],
            Some(Instant::now() + Duration::from_millis(10)),
            |_| {},
        )
        .await?;
        assert_eq!(host.pending_lookups(), 1);
        assert_eq!(host.pending_stub_requests(), 1);
        udp.send_to(&answer(&q[..n], 1, &[192, 0, 2, 2]), peer)
            .await?;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            assert_eq!(data(&frame(&mut second).await?)?, [192, 0, 2, 2]);
            assert!(data(&frame(&mut second).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn genuine_socket_backpressure_retains_queued_replies_across_canceled_drive() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("backpressure");
        let listener = local::bind(&p)?;
        socket2::SockRef::from(&listener).set_send_buffer_size(4096)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let limits = Limits {
            max_pending_bytes: 8192,
            ..Limits::default()
        };
        setup!(host, limits, 4, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        let mut s = UnixStream::connect(&p).await?;
        socket2::SockRef::from(&s).set_recv_buffer_size(4096)?;
        let listeners = [Listener::Unix(&listener)];
        let accepted = poll_fn(|cx| listeners[0].poll_canonical_connection(cx)).await?;
        socket2::SockRef::from(accepted.connection()).set_send_buffer_size(4096)?;
        let send_buffer = socket2::SockRef::from(accepted.connection()).send_buffer_size()?;
        let receive_buffer = socket2::SockRef::from(&s).recv_buffer_size()?;
        assert!(host.admit(accepted, |_| {})?);
        s.write_all(&req(1, Family::V4, b"large.example")?).await?;
        let mut q = [0; 512];
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let payload = vec![0xa7; 8000];
        udp.send_to(&answer(&q[..n], 1, &payload), peer).await?;
        // Finish the real DNS response/cache insertion before flooding cached
        // requests. Otherwise read-ready IPC can race the UDP response and fill
        // lookup admission instead of exercising transmit backpressure.
        driven(&mut host, &listeners, async {
            assert_eq!(data(&frame(&mut s).await?)?, payload);
            assert!(data(&frame(&mut s).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        let mut submitted = Vec::new();
        for id in 2..=30 {
            submitted.extend_from_slice(&req(id, Family::V4, b"large.example")?);
        }
        s.write_all(&submitted).await?;
        let pressure_deadline = Instant::now() + Duration::from_secs(2);
        while host.pending_effects() == 0 || host.pending_tx_bytes() == 0 {
            if Instant::now() >= pressure_deadline {
                return Err(format!(
                    "native socket did not reach backpressure: send={send_buffer}, receive={receive_buffer}, connections={}, queued={}, effects={}, report={:?}",
                    host.connections(), host.pending_tx_bytes(), host.pending_effects(), host.report()
                ).into());
            }
            host.drive(
                &listeners,
                Some(Instant::now() + Duration::from_millis(5)),
                |_| {},
            )
            .await?;
        }
        let canceled = tokio::time::timeout(
            Duration::from_millis(40),
            host.drive(&listeners, None, |_| {}),
        )
        .await;
        assert!(canceled.is_err());
        assert!(host.pending_effects() > 0);
        assert!(host.current_effect().is_none());
        assert!(host.pending_tx_bytes() > 0);
        assert!(host.pending_tx_bytes() <= 8192);
        let before = host.report().requests;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            for id in 2u32..=30 {
                let b = frame(&mut s).await?;
                assert_eq!(&b[4..8], &id.to_ne_bytes());
                assert_eq!(data(&b)?, payload);
                let end = frame(&mut s).await?;
                assert_eq!(&end[4..8], &id.to_ne_bytes());
                assert!(data(&end)?.is_empty());
            }
            Ok::<_, E>(())
        })
        .await??;
        assert!(host.report().requests >= before);
        assert_eq!(host.report().requests, 30);
        assert_eq!(host.report().udp_sends, 1);
        assert_eq!(host.pending_effects(), 0);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn actual_ipc_no_upstream_uses_original_thirty_second_monotonic_deadline() -> Result<(), E> {
    rt()?.block_on(async {
        tokio::time::pause();
        let p = path("timeout");
        let listener = local::bind(&p)?;
        setup!(host, Limits::default(), 4, b"");
        let mut s = UnixStream::connect(&p).await?;
        s.write_all(&req(81, Family::V4, b"not-in-hosts.example")?)
            .await?;
        host.drive(
            &[Listener::Unix(&listener)],
            Some(Instant::now() + Duration::from_millis(1)),
            |_| {},
        )
        .await?;
        assert_eq!(host.pending_lookups(), 1);
        assert_eq!(host.pending_stub_requests(), 0);
        assert_eq!(host.report().unavailable_queries, 1);
        tokio::time::advance(Duration::from_secs(29)).await;
        host.drive(&[Listener::Unix(&listener)], Some(Instant::now()), |_| {})
            .await?;
        assert_eq!(host.pending_lookups(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            assert!(data(&frame(&mut s).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.report().queued_frames, 1);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn actual_consumed_dns_capacity_error_retains_datagram_and_original_owner() -> Result<(), E> {
    // A compressed owner still consumes its full name in the expanded arena.
    let name = b"capacity.example";
    let one_answer_arena = 2 * (name.len() + 2) + 4;
    dns_capacity_retains_datagram(
        "expanded-resource",
        Limits {
            dns_arena_bytes: one_answer_arena - 1,
            ..Limits::default()
        },
        name,
        1,
    )?;
    dns_capacity_retains_datagram("cache-resource", Limits::default(), name, 129)
}

fn dns_capacity_retains_datagram(
    label: &str,
    limits: Limits,
    name: &[u8],
    count: u16,
) -> Result<(), E> {
    rt()?.block_on(async {
        let p = path(label);
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(host, limits, 4, b"");
        host.add_dns_endpoint(udp.local_addr()?)?;
        let mut s = UnixStream::connect(&p).await?;
        s.write_all(&req(44, Family::V4, name)?).await?;
        let mut q = [0; 512];
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let one = answer(&q[..n], 1, &[192, 0, 2, 44]);
        let mut response = one.clone();
        response[6..8].copy_from_slice(&count.to_be_bytes());
        for _ in 1..count {
            response.extend_from_slice(&one[n..]);
        }
        udp.send_to(&response, peer).await?;
        let failed = host
            .drive(
                &[Listener::Unix(&listener)],
                Some(Instant::now() + Duration::from_secs(1)),
                |_| {},
            )
            .await;
        assert!(matches!(
            failed,
            Err(gnunet_resolver_host::HostError::Core(
                gnunet_types::Error::Capacity
            ))
        ));
        assert!(host.has_pending_dns_datagram());
        assert_eq!(host.pending_lookups(), 1);
        assert_eq!(host.pending_stub_requests(), 1);
        assert_eq!(host.report().queued_frames, 0);
        let again = host
            .drive(&[Listener::Unix(&listener)], Some(Instant::now()), |_| {})
            .await;
        assert!(matches!(
            again,
            Err(gnunet_resolver_host::HostError::Core(
                gnunet_types::Error::Capacity
            ))
        ));
        assert!(host.has_pending_dns_datagram());
        assert_eq!(host.report().requests, 1);
        assert_eq!(host.report().dns_results, 0);
        host.shutdown(ShutdownMode::Immediate)?;
        assert!(!host.has_pending_dns_datagram());
        assert_eq!(host.connections(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        let mut b = [0];
        assert_eq!(s.read(&mut b).await?, 0);
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}

#[test]
fn actual_tcp_acl_denial_never_allocates_client_and_unix_still_works() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("acl");
        let unix = local::bind(&p)?;
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut config = gnunet_config::Configuration::new(Default::default());
        config.set_value(b"resolver", b"REJECT_FROM", Some(b"127.0.0.1;"))?;
        let options = ServiceOptions {
            access: gnunet_service_runtime::acl::AccessPolicy::from_config(&config, b"resolver")?,
            ..ServiceOptions::default()
        };
        setup!(
            host,
            Limits::default(),
            4,
            b"192.0.2.90 acl.example\n",
            options
        );
        driven(
            &mut host,
            &[Listener::Unix(&unix), Listener::Tcp(&tcp)],
            async {
                let mut denied = TcpStream::connect(tcp.local_addr()?).await?;
                let mut end = [0];
                assert_eq!(denied.read(&mut end).await?, 0);
                let mut accepted = UnixStream::connect(&p).await?;
                accepted
                    .write_all(&req(90, Family::V4, b"acl.example")?)
                    .await?;
                assert_eq!(data(&frame(&mut accepted).await?)?, [192, 0, 2, 90]);
                assert!(data(&frame(&mut accepted).await?)?.is_empty());
                Ok::<_, E>(())
            },
        )
        .await??;
        assert_eq!(host.report().accepted, 2);
        assert_eq!(host.report().admitted, 1);
        assert_eq!(host.report().rejected, 1);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(unix);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn actual_wall_clock_timer_wakes_no_upstream_lookup_after_thirty_seconds() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("real-timeout");
        let listener = local::bind(&p)?;
        setup!(host, Limits::default(), 4, b"");
        let started = Instant::now();
        let mut client = UnixStream::connect(&p).await?;
        client
            .write_all(&req(99, Family::V4, b"real-timeout.example")?)
            .await?;
        let ended = {
            let listeners = [Listener::Unix(&listener)];
            let mut drive = std::pin::pin!(host.drive(&listeners, None, |_| {}));
            let mut result = std::pin::pin!(frame(&mut client));
            tokio::time::timeout(
                Duration::from_secs(35),
                poll_fn(|cx| {
                    if let Poll::Ready(answer) = result.as_mut().poll(cx) {
                        return Poll::Ready(answer);
                    }
                    match drive.as_mut().poll(cx) {
                        Poll::Ready(Err(error)) => Poll::Ready(Err(Box::new(error) as E)),
                        Poll::Ready(Ok(_)) => {
                            Poll::Ready(Err("reactor stopped before original timeout".into()))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }),
            )
            .await??
        };
        assert!(data(&ended)?.is_empty());
        assert!(started.elapsed() >= Duration::from_secs(30));
        assert_eq!(host.report().queued_frames, 1);
        assert_eq!(host.report().unavailable_queries, 1);
        assert_eq!(host.pending_lookups(), 0);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn blocked_output_does_not_delay_unrelated_stub_cancellation_or_cached_reply() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("isolated-backpressure");
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(
            host,
            Limits {
                max_pending_bytes: 8192,
                ..Limits::default()
            },
            4,
            b"192.0.2.67 known.example\n"
        );
        host.add_dns_endpoint(udp.local_addr()?)?;
        host.set_dns_retry(gnunet_types::Duration(100_000_000))?;
        let mut slow = UnixStream::connect(&p).await?;
        socket2::SockRef::from(&slow).set_recv_buffer_size(4096)?;
        slow.write_all(&req(1, Family::V4, b"large.example")?)
            .await?;
        let mut q = [0; 512];
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let payload = vec![0xb6; 8000];
        udp.send_to(&answer(&q[..n], 1, &payload), peer).await?;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            assert_eq!(data(&frame(&mut slow).await?)?, payload);
            assert!(data(&frame(&mut slow).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        let mut victim = UnixStream::connect(&p).await?;
        victim
            .write_all(&req(888, Family::V4, b"must-be-canceled.example")?)
            .await?;
        driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        assert_eq!(host.pending_stub_requests(), 1);

        let mut submitted = Vec::new();
        for id in 2..=31 {
            submitted.extend_from_slice(&req(id, Family::V4, b"large.example")?);
        }
        slow.write_all(&submitted).await?;
        let listeners = [Listener::Unix(&listener)];
        let deadline = Instant::now() + Duration::from_secs(2);
        while host.pending_effects() == 0 || host.pending_tx_bytes() == 0 {
            if Instant::now() >= deadline {
                return Err("slow Resolver client did not reach backpressure".into());
            }
            host.drive(
                &listeners,
                Some(Instant::now() + Duration::from_millis(5)),
                |_| {},
            )
            .await?;
        }
        assert!(host.current_effect().is_none());
        assert_eq!(host.pending_stub_requests(), 1);

        drop(victim);
        while host.connections() != 1 && Instant::now() < deadline {
            host.drive(
                &listeners,
                Some(Instant::now() + Duration::from_millis(5)),
                |_| {},
            )
            .await?;
        }
        assert_eq!(host.connections(), 1);
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        assert!(host.pending_effects() > 0);

        let mut ready = UnixStream::connect(&p).await?;
        ready
            .write_all(&req(777, Family::V4, b"known.example")?)
            .await?;
        driven(&mut host, &listeners, async {
            let reply = frame(&mut ready).await?;
            assert_eq!(&reply[4..8], &777u32.to_ne_bytes());
            assert_eq!(data(&reply)?, [192, 0, 2, 67]);
            assert!(data(&frame(&mut ready).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert!(host.pending_effects() > 0);

        driven(&mut host, &listeners, async {
            for id in 2u32..=31 {
                let b = frame(&mut slow).await?;
                assert_eq!(&b[4..8], &id.to_ne_bytes());
                assert_eq!(data(&b)?, payload);
                assert!(data(&frame(&mut slow).await?)?.is_empty());
            }
            Ok::<_, E>(())
        })
        .await??;
        assert_eq!(host.report().udp_sends, 2);
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        assert!(
            matches!(udp.try_recv_from(&mut q),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
#[test]
fn consumed_datagram_waits_behind_real_tx_pressure_then_recovers_on_drive() -> Result<(), E> {
    rt()?.block_on(async {
        let p = path("pending-recover");
        let listener = local::bind(&p)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        setup!(
            host,
            Limits {
                max_pending_bytes: 8192,
                ..Limits::default()
            },
            4,
            b""
        );
        host.add_dns_endpoint(udp.local_addr()?)?;
        let mut slow = UnixStream::connect(&p).await?;
        socket2::SockRef::from(&slow).set_recv_buffer_size(4096)?;
        slow.write_all(&req(1, Family::V4, b"large.example")?)
            .await?;
        let mut q = [0; 512];
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let payload = vec![0x7d; 8000];
        udp.send_to(&answer(&q[..n], 1, &payload), peer).await?;
        driven(&mut host, &[Listener::Unix(&listener)], async {
            assert_eq!(data(&frame(&mut slow).await?)?, payload);
            assert!(data(&frame(&mut slow).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        let mut fast = UnixStream::connect(&p).await?;
        fast.write_all(&req(67, Family::V4, b"pending.example")?)
            .await?;
        let (n, peer) = driven(
            &mut host,
            &[Listener::Unix(&listener)],
            udp.recv_from(&mut q),
        )
        .await??;
        let mut submitted = Vec::new();
        for id in 2..=31 {
            submitted.extend_from_slice(&req(id, Family::V4, b"large.example")?);
        }
        slow.write_all(&submitted).await?;
        host.drive(
            &[Listener::Unix(&listener)],
            Some(Instant::now() + Duration::from_millis(10)),
            |_| {},
        )
        .await?;
        assert!(host.pending_effects() > 0);
        assert!(host.current_effect().is_none());
        assert!(!host.has_pending_dns_datagram());
        udp.send_to(&answer(&q[..n], 1, &[192, 0, 2, 67]), peer)
            .await?;
        host.drive(
            &[Listener::Unix(&listener)],
            Some(Instant::now() + Duration::from_millis(10)),
            |_| {},
        )
        .await?;
        assert!(host.has_pending_dns_datagram());
        assert_eq!(host.pending_lookups(), 1);
        assert_eq!(host.pending_stub_requests(), 1);
        driven(&mut host, &[Listener::Unix(&listener)], async {
            for _ in 2..=31 {
                assert_eq!(data(&frame(&mut slow).await?)?, payload);
                assert!(data(&frame(&mut slow).await?)?.is_empty());
            }
            assert_eq!(data(&frame(&mut fast).await?)?, [192, 0, 2, 67]);
            assert!(data(&frame(&mut fast).await?)?.is_empty());
            Ok::<_, E>(())
        })
        .await??;
        assert!(!host.has_pending_dns_datagram());
        assert_eq!(host.pending_lookups(), 0);
        assert_eq!(host.pending_stub_requests(), 0);
        assert_eq!(host.report().udp_sends, 2);
        host.shutdown(ShutdownMode::Immediate)?;
        drop(listener);
        std::fs::remove_file(p)?;
        Ok(())
    })
}
