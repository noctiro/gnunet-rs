use super::{
    Bounds, Cause, Close, DnsLimits, Instant, NativeError, Operation, RecordType, RecursiveDns,
    Report, Run, Value, dnssec,
};
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{DnsAttempt, EffectKind, Instance, Limits, Lookup, Policy, Resolver};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, serialize};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    network::SocketPolicy,
};
use gnunet_types::{AbsoluteTime, Error as Fault};
use std::{
    error::Error,
    fs,
    future::poll_fn,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

#[test]
fn compressed_reply_respects_the_configured_expansion_cap() -> Result<(), Box<dyn Error>> {
    const ANSWERS: u8 = 5;
    let mut wire = vec![0x12, 0x34, 0x84, 0, 0, 1, 0, ANSWERS, 0, 0, 0, 0];
    let mut name = Vec::new();
    for len in [63u8, 63, 63, 61] {
        name.push(len);
        name.resize(name.len() + usize::from(len), b'x');
    }
    name.push(0);
    wire.extend_from_slice(&name);
    wire.extend_from_slice(&[0, 1, 0, 1]);
    let expanded = usize::from(ANSWERS) * name.len();
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(u64::MAX - 1),
        Instant::now() + Duration::from_secs(5),
    )?;
    let decode = |input: &[u8], arena_bytes| {
        let dns = RecursiveDns::new(
            Arc::new(SystemClock),
            &[],
            DnsLimits {
                arena_bytes,
                ..DnsLimits::default()
            },
            SocketPolicy::default(),
        )?;
        Run::new(dns.shared, bounds).parse(input, 1, false)
    };
    // The whole name can borrow the question, or the first label and the rest
    // must be assembled. The latter crosses the inline arena size and retries.
    for owner in [&[0xc0, 12][..], &[63][..]] {
        let mut input = wire.clone();
        for _ in 0..ANSWERS {
            input.extend_from_slice(owner);
            if owner == [63] {
                input.extend_from_slice(&name[1..64]);
                input.extend_from_slice(&[0xc0, 12 + 64]);
            }
            input.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
        }
        assert_eq!(
            decode(&input, expanded)?.answers.len(),
            usize::from(ANSWERS)
        );
        assert!(matches!(
            decode(&input, expanded - 1),
            Err(error) if error.reason() == Fault::Capacity
        ));
    }
    Ok(())
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bootstrap_refreshes_for_new_operations_and_keeps_the_original_snapshot()
-> Result<(), Box<dyn Error>> {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce)?;
    let directory = std::env::temp_dir().join(format!(
        "gnunet-test-dns-bootstrap-{:016x}",
        u64::from_ne_bytes(nonce)
    ));
    fs::create_dir(&directory)?;
    let fixture = Fixture(directory);
    let path = fixture.0.join("resolv.conf");
    let dns = RecursiveDns::from_resolv_conf(
        Arc::new(SystemClock),
        &path,
        1024,
        DnsLimits::default(),
        SocketPolicy::default(),
    )?;
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(u64::MAX - 1),
        Instant::now() + Duration::from_secs(30),
    )?;
    assert!(Run::new(dns.shared.clone(), bounds).bootstrap().is_err());

    fs::write(&path, "nameserver 127.0.0.1\n")?;
    let first = Run::new(dns.shared.clone(), bounds);
    let first_server = SocketAddr::from(([127, 0, 0, 1], 53));
    assert_eq!(first.bootstrap()?, &[first_server]);

    fs::write(&path, "nameserver 127.0.0.2\n")?;
    let second_server = SocketAddr::from(([127, 0, 0, 2], 53));
    assert_eq!(Run::new(dns.shared, bounds).bootstrap()?, &[second_server]);
    assert_eq!(first.bootstrap()?, &[first_server]);
    Ok(())
}

#[test]
fn application_bootstrap_replacement_and_revocation_are_operation_scoped()
-> Result<(), Box<dyn Error>> {
    let first_server = SocketAddr::from(([127, 0, 0, 1], 10053));
    let second_server = "[fe80::1%7]:10054".parse()?;
    let (sender, receiver) = tokio::sync::watch::channel(Arc::<[SocketAddr]>::from([first_server]));
    let dns = RecursiveDns::from_snapshots(
        Arc::new(SystemClock),
        Arc::new(move || Arc::clone(&receiver.borrow())),
        DnsLimits::default(),
        SocketPolicy::default(),
    )?;
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(u64::MAX - 1),
        Instant::now() + Duration::from_secs(30),
    )?;
    let first = Run::new(dns.shared.clone(), bounds);
    assert_eq!(first.bootstrap()?, &[first_server]);

    let _original = sender.send_replace(Arc::from([second_server]));
    let next = Run::new(dns.shared.clone(), bounds);
    assert_eq!(next.bootstrap()?, &[second_server]);
    assert_eq!(first.bootstrap()?, &[first_server]);

    let _original = sender.send_replace(Arc::from([]));
    let revoked = Run::new(dns.shared, bounds);
    assert!(matches!(
        revoked.bootstrap(),
        Err(ref error) if error.reason() == Fault::NotReady
    ));
    assert_eq!(next.bootstrap()?, &[second_server]);
    Ok(())
}

#[test]
fn oversized_datagram_is_rejected_before_tcp_fallback() -> Result<(), Box<dyn Error>> {
    const MAXIMUM: usize = 512;
    let (value, report, received) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let address = tcp.local_addr()?;
                let udp = UdpSocket::bind(address).await?;
                let dns = RecursiveDns::new(
                    Arc::new(SystemClock),
                    &[],
                    DnsLimits {
                        bytes: MAXIMUM,
                        port: address.port(),
                        ..DnsLimits::default()
                    },
                    SocketPolicy::default(),
                )?;
                let bounds = Bounds::new(
                    AbsoluteTime::from_micros(u64::MAX - 1),
                    Instant::now() + Duration::from_secs(5),
                )?;
                let attempt = delegation(None)?;
                let mut query = dns.query(&attempt, bounds)?;
                let upstream = tokio::spawn(async move {
                    let mut query = [0; MAXIMUM];
                    let (n, peer) = udp.recv_from(&mut query).await?;
                    let mut oversized = [0; MAXIMUM + 1];
                    oversized[..n].copy_from_slice(&query[..n]);
                    oversized[2] |= 0x80;
                    udp.send_to(&oversized, peer).await?;
                    oversized[2] |= 0x02;
                    udp.send_to(&oversized[..n], peer).await?;

                    let (mut stream, _) = tcp.accept().await?;
                    let length = usize::from(stream.read_u16().await?);
                    if length != n {
                        return Err(io::Error::other("TCP fallback changed the query length"));
                    }
                    let mut replay = [0; MAXIMUM];
                    stream.read_exact(&mut replay[..length]).await?;
                    if replay[..length] != query[..n] {
                        return Err(io::Error::other("TCP fallback changed the query bytes"));
                    }
                    let mut reply = query[..n].to_vec();
                    reply[2] |= 0x84;
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 44,
                    ]);
                    let size = u16::try_from(reply.len()).map_err(io::Error::other)?;
                    stream.write_u16(size).await?;
                    stream.write_all(&reply).await?;
                    Ok(oversized.len() + n + 2 + reply.len())
                });
                let now = SystemClock.sample()?.now;
                let value = poll_fn(|cx| query.poll(cx, now)).await?;
                let Close::Closed(Report::Dns(report)) = poll_fn(|cx| query.poll_close(cx)).await
                else {
                    return Err("DNS operation did not close".into());
                };
                Ok::<_, Box<dyn Error>>((value, report, upstream.await??))
            })
            .await?
        })?;
    assert!(matches!(value, Value::Records { records, spent: 2 }
        if records.len() == 1 && records[0].data == [192, 0, 2, 44]));
    assert_eq!(report.exchanges, 1);
    assert_eq!(report.udp_bindings, 1);
    assert_eq!(report.tcp_connections, 1);
    assert_eq!(report.rejected_datagrams, 1);
    assert_eq!(report.read_bytes, u64::try_from(received)?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn dns_protection_refusal_prevents_udp_send_and_tcp_connect() -> Result<(), Box<dyn Error>> {
    use super::exchange::QueryFlags;
    use gnunet_dns::{Header, Type};
    use std::sync::atomic::{AtomicUsize, Ordering};

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            listener.set_nonblocking(true)?;
            let address = listener.local_addr()?;
            let udp = Arc::new(UdpSocket::bind(address).await?);
            for allowed in [0, 1] {
                let attempts = Arc::new(AtomicUsize::new(0));
                let calls = attempts.clone();
                let sockets = SocketPolicy::protected(move |_| {
                    if calls.fetch_add(1, Ordering::Relaxed) < allowed {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::PermissionDenied.into())
                    }
                });
                let dns = RecursiveDns::new(
                    Arc::new(SystemClock),
                    &[],
                    DnsLimits::default(),
                    sockets,
                )?;
                let deadline = AbsoluteTime::from_micros(u64::MAX - 1);
                let run = Run::new(
                    dns.shared,
                    Bounds::new(deadline, Instant::now() + Duration::from_secs(5))?,
                );
                let mut budget = run.budget(2)?;
                // Permit only UDP on the second attempt and request TCP fallback.
                let responder = (allowed == 1).then(|| {
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        let mut packet = [0; 512];
                        let (len, peer) = udp.recv_from(&mut packet).await?;
                        let mut header = Header::decode(&packet[..len])?;
                        header.flags = header
                            .flags
                            .with_query_or_response(true)
                            .with_message_truncated(true);
                        header.encode(&mut packet[..len])?;
                        udp.send_to(&packet[..len], peer).await?;
                        Ok::<_, Box<dyn Error + Send + Sync>>(())
                    })
                });
                let reply = run
                    .exchange(
                        b"\x07example\0",
                        Type::A.0,
                        address,
                        &mut budget,
                        deadline,
                        QueryFlags {
                            recursion_desired: false,
                            dnssec: false,
                        },
                    )
                    .await;
                assert!(matches!(
                    reply,
                    Err(error) if matches!(error.cause(), Cause::Io(error) if error.kind() == io::ErrorKind::PermissionDenied)
                ));
                if let Some(responder) = responder {
                    responder.await?.map_err(io::Error::other)?;
                }
                assert_eq!(attempts.load(Ordering::Relaxed), allowed + 1);
                assert!(matches!(
                    udp.try_recv_from(&mut [0; 512]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock
                ));
                assert!(matches!(
                    listener.accept(),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock
                ));
            }
            Ok(())
        })
}

fn delegation(security: Option<RecordData<'_>>) -> Result<DnsAttempt, Fault> {
    let secret = ZoneSecret::Edkey(EdkeySecret::from_seed([19; 32]));
    let mut scalars = ['\0'; 16];
    let mut label = [0; 16];
    let label = Label::normalize("bridge", &mut scalars, &mut label)?;
    let bridge = RecordData {
        expiration_time: 100,
        record_type: RecordType::GNS2DNS,
        flags: RecordFlags::CRITICAL,
        data: b"example\x00127.0.0.1\0",
    };
    let records: Vec<_> = core::iter::once(bridge).chain(security).collect();
    let mut plaintext = [0; 256];
    let mut wire = [0; 512];
    let count = serialize(&records, &mut plaintext)?;
    let block = secret.seal(label, 100, &plaintext[..count], &mut wire)?;
    let mut owner = Instance::new();
    let mut resolver = Resolver::new(
        &mut owner,
        Limits {
            steps: 4,
            ..Limits::default()
        },
    )?;
    let id = resolver.lookup(Lookup {
        zone: secret.public_key(),
        name: "fallback.bridge",
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 1,
    })?;
    let revocation = resolver.effect(id)?.ok_or(Fault::NotReady)?.id;
    resolver.revoked(revocation, false)?;
    let cache = resolver.effect(id)?.ok_or(Fault::NotReady)?.id;
    resolver.cached(cache, Some(block.as_bytes()), 10)?;
    match &resolver.effect(id)?.ok_or(Fault::NotReady)?.kind {
        EffectKind::Dns(attempt) => Ok(attempt.clone()),
        _ => Err(Fault::NotReady),
    }
}

#[test]
fn missing_validator_and_expired_trust_do_not_downgrade() -> Result<(), Box<dyn Error>> {
    let mut ds = [0; 36];
    ds[..4].copy_from_slice(&[0x11, 0x22, 15, 2]);
    let attempt = delegation(Some(RecordData {
        expiration_time: 100,
        record_type: RecordType::new(43),
        flags: RecordFlags::NONE,
        data: &ds,
    }))?;
    let dns = RecursiveDns::new(
        Arc::new(SystemClock),
        &[],
        DnsLimits::default(),
        SocketPolicy::default(),
    )?;
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(u64::MAX - 1),
        Instant::now() + Duration::from_secs(5),
    )?;
    assert!(matches!(
        dns.query(&attempt, bounds),
        Err(NativeError::Dns(err)) if matches!(err.cause(), Cause::SecurityUnavailable { records: 1 })
    ));

    let dns = dns.with_dnssec(dnssec::Limits::default())?;
    let mut operation = dns.query(&attempt, bounds)?;
    drop(attempt);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let now = SystemClock.sample()?.now;
            assert!(matches!(
                poll_fn(|cx| operation.poll(cx, now)).await,
                Err(NativeError::Dns(err)) if err.reason() == Fault::Deadline && err.spent() == 0
            ));
            let Close::Closed(Report::Dns(report)) = poll_fn(|cx| operation.poll_close(cx)).await
            else {
                return Err("DNSSEC operation did not close".into());
            };
            assert_eq!(report.exchanges, 0);
            Ok(())
        })
}
