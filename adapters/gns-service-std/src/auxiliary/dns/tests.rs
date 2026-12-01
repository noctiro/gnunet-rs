use super::{
    Bounds, Cause, Close, DnsLimits, Instant, NativeError, Operation, RecordType, RecursiveDns,
    Report, Run, Value, dnssec,
};
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{DnsAttempt, EffectKind, Instance, Limits, Lookup, Policy, Resolver};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, serialize};
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "Checks acceptance and refusal at the exact expansion cap"
)]
fn compressed_reply_retries_at_the_configured_expansion_cap() -> Result<(), Box<dyn Error>> {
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
    for _ in 0..ANSWERS {
        wire.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
    }
    let expanded = usize::from(ANSWERS) * name.len();
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(u64::MAX - 1),
        Instant::now() + Duration::from_secs(5),
    )?;
    let decode = |arena_bytes| {
        let dns = RecursiveDns::new(
            Arc::new(SystemClock),
            &[],
            DnsLimits {
                arena_bytes,
                ..DnsLimits::default()
            },
        )?;
        Run::new(dns.shared, bounds).parse(&wire, 1, false)
    };
    assert_eq!(decode(expanded)?.answers.len(), usize::from(ANSWERS));
    assert!(
        matches!(decode(expanded - 1), Err(error) if error.reason() == gnunet_types::Error::Capacity)
    );
    Ok(())
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert snapshot identities while propagating setup and file errors"
)]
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
    let dns =
        RecursiveDns::from_resolv_conf(Arc::new(SystemClock), &path, 1024, DnsLimits::default())?;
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "Checks wire identity and exact UDP/TCP observations at the socket boundary"
)]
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "Verifies required trust never starts an ordinary DNS exchange"
)]
fn missing_validator_and_expired_trust_do_not_downgrade() -> Result<(), Box<dyn Error>> {
    let mut ds = [0; 36];
    ds[..4].copy_from_slice(&[0x11, 0x22, 15, 2]);
    let attempt = delegation(Some(RecordData {
        expiration_time: 100,
        record_type: RecordType::new(43),
        flags: RecordFlags::NONE,
        data: &ds,
    }))?;
    let dns = RecursiveDns::new(Arc::new(SystemClock), &[], DnsLimits::default())?;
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
