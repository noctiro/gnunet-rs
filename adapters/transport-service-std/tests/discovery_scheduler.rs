//! Official PEERSTORE messages on private local sockets.
#![cfg(unix)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assertions cover externally observable readiness, credit and retirement"
)]

use gnunet_peerstore_client_host::{
    EndpointSource, Epoch, Instance, Operation, Progress,
    clock::{RuntimeClock, SystemClock},
    ipc::{Envelope, Record, Request, Response},
};
use gnunet_transport::PeerId;
use gnunet_transport_host::discovery::{AddressSource, VisitControl};
use gnunet_transport_service_host::{
    discovery::{
        Event, HELLO_KEY, HELLO_SUBSYSTEM, Limits, Provider, Source, URL_KEY, URL_SUBSYSTEM,
    },
    time::Clock,
};
use gnunet_wire::official::MessageHeader;
use std::{
    future::poll_fn,
    num::NonZeroUsize,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

type Failure = Box<dyn std::error::Error + Send + Sync>;
const FIRST: PeerId = PeerId([11; 32]);
const SECOND: PeerId = PeerId([12; 32]);
const REPLACEMENT: PeerId = PeerId([13; 32]);
const ADDRESS: &[u8] = b"tcp-local";

struct Directory(PathBuf);

impl Directory {
    fn new() -> Result<Self, Failure> {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let path = PathBuf::from(format!("/tmp/gds-{}-{stamp}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}

async fn read_frame(socket: &mut UnixStream) -> Result<Option<Vec<u8>>, Failure> {
    let mut header = [0; 4];
    if socket.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    socket.read_exact(&mut header[1..]).await?;
    let mut frame = vec![0; MessageHeader::decode(&header)?.size()];
    frame[..4].copy_from_slice(&header);
    socket.read_exact(&mut frame[4..]).await?;
    Ok(Some(frame))
}

async fn send(socket: &mut UnixStream, response: Response<'_>) -> Result<(), Failure> {
    let mut frame = vec![0; response.encoded_len()?];
    response.encode(&mut frame)?;
    socket.write_all(&frame).await?;
    Ok(())
}

async fn serve(mut socket: UnixStream, first_expiry: Option<u64>) -> Result<(), Failure> {
    let mut frame = read_frame(&mut socket)
        .await?
        .ok_or("missing PEERSTORE START")?;
    if let Request::MonitorStart(start) = Request::decode(&frame)? {
        assert_eq!(start.filter.key, Some(HELLO_KEY));
        assert_eq!(start.filter.subsystem, Some(HELLO_SUBSYSTEM));
        assert!(start.iterate_first);
        send(&mut socket, Response::MonitorSync).await?;
        assert!(read_frame(&mut socket).await?.is_none());
        return Ok(());
    }
    let mut pending = std::collections::BTreeMap::new();
    let mut first_stopped = false;
    loop {
        match Request::decode(&frame)? {
            Request::IterateStart(start) => {
                assert_eq!(start.filter.key, Some(URL_KEY));
                assert_eq!(start.filter.subsystem, Some(URL_SUBSYSTEM));
                let peer = PeerId(start.filter.peer.ok_or("missing exact peer selector")?);
                let response = if peer == REPLACEMENT {
                    // SECOND still owns the cache slot; this query has no records.
                    Response::IterateEnd {
                        rid: start.rid,
                        result: 1,
                    }
                } else {
                    pending.insert(start.rid, peer);
                    Response::Record(Envelope {
                        rid: start.rid,
                        options: 0,
                        reserved: 0,
                        record: Record {
                            peer: peer.0,
                            expiry: first_expiry.filter(|_| peer == FIRST).unwrap_or(u64::MAX),
                            subsystem: Some(URL_SUBSYSTEM),
                            key: Some(URL_KEY),
                            value: b"tcp-local\0",
                        },
                    })
                };
                send(&mut socket, response).await?;
            }
            Request::IterateNext { rid, limit } => {
                assert_eq!(limit, 1);
                let peer = *pending
                    .get(&rid)
                    .ok_or("NEXT does not belong to an original START")?;
                if peer != FIRST {
                    let released = if let Some(expires) = first_expiry {
                        SystemClock.sample()?.now.as_micros() >= expires
                    } else {
                        first_stopped
                    };
                    assert!(
                        released,
                        "blocked record was credited before capacity was released"
                    );
                    pending.remove(&rid);
                    send(&mut socket, Response::IterateEnd { rid, result: 1 }).await?;
                }
            }
            Request::IterateStop { rid } => {
                assert_eq!(pending.remove(&rid), Some(FIRST));
                first_stopped = true;
            }
            _ => return Err("unexpected command on the shared query source".into()),
        }
        let Some(next) = read_frame(&mut socket).await? else {
            break;
        };
        frame = next;
    }
    assert!(first_stopped, "the first query did not receive STOP");
    assert!(
        pending.is_empty(),
        "query connection closed with pending work"
    );
    Ok(())
}

#[derive(Default)]
struct Evidence<'id> {
    synced: Vec<(PeerId, Epoch<'id>, Operation<'id>)>,
    retired: Vec<PeerId>,
    query_blocked: bool,
    expired: Vec<Source>,
}

impl<'id> Evidence<'id> {
    fn observe(&mut self, event: Event<'id>) {
        match event {
            Event::Native {
                source: Source::Monitor(peer),
                progress: Progress::Sync { epoch, operation },
            } => self.synced.push((peer, epoch, operation)),
            Event::Retired { peer } => self.retired.push(peer),
            Event::Blocked {
                source: Source::Queries,
                ..
            } => self.query_blocked = true,
            Event::NativeDeadline { source } => self.expired.push(source),
            _ => {}
        }
    }

    fn sync(&self, peer: PeerId) -> Option<(Epoch<'id>, Operation<'id>)> {
        self.synced
            .iter()
            .find(|&(p, _, _)| *p == peer)
            .map(|&(_, e, op)| (e, op))
    }
}

async fn until<'id>(
    provider: &mut Provider<'id>,
    evidence: &mut Evidence<'id>,
    done: impl Fn(&Provider<'id>, &Evidence<'id>) -> bool,
) -> Result<(), Failure> {
    poll_fn(|cx| {
        let progress = provider.poll(cx, None, &mut |event| evidence.observe(event));
        match progress {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            _ if done(provider, evidence) => Poll::Ready(Ok(())),
            _ => Poll::Pending,
        }
    })
    .await
}

#[derive(Clone, Copy)]
enum Release {
    Retirement,
    Expiration,
}

async fn exercise(release: Release) -> Result<(), Failure> {
    let directory = Directory::new()?;
    let path = directory.0.join("p");
    let listener = UnixListener::bind(&path)?;
    let port: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let utc = port.sample()?.now.as_micros();
    let first_expiry = match release {
        Release::Retirement => None,
        Release::Expiration => Some(utc + 1_000_000),
    };
    let service = tokio::spawn(async move {
        let mut actors = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let (socket, _) = listener.accept().await?;
            actors.spawn(serve(socket, first_expiry));
        }
        while let Some(result) = actors.join_next().await {
            result??;
        }
        Ok::<(), Failure>(())
    });
    let clock = Clock::new(port.clone())?;
    let mut query = Instance::new();
    let mut monitors = [Instance::new(), Instance::new()];
    let mut provider = Provider::new(
        &mut query,
        &mut monitors,
        EndpointSource::unix_with_clock(path, port),
        clock,
        gnunet_peerstore_client_host::Limits {
            io_slice_bytes: 7,
            ..Default::default()
        },
        Limits {
            peers: 2,
            cache_records: 1,
            io_quantum: NonZeroUsize::MIN,
            ..Limits::default()
        },
    )?;
    let mut evidence = Evidence::default();
    let visit = |provider: &mut Provider<'_>, peer| {
        provider.visit(peer, utc, 0, NonZeroUsize::MIN, &mut |_| {
            Ok(VisitControl::Continue)
        })
    };
    assert!(!visit(&mut provider, FIRST)?.finished);
    until(&mut provider, &mut evidence, |p, e| {
        p.candidate(FIRST, ADDRESS).is_some() && e.sync(FIRST).is_some()
    })
    .await?;
    let (first_epoch, first_operation) = evidence.sync(FIRST).ok_or("first SYNC missing")?;

    assert!(!visit(&mut provider, SECOND)?.finished);
    until(&mut provider, &mut evidence, |_, e| {
        e.query_blocked && e.sync(SECOND).is_some()
    })
    .await?;
    assert!(!provider.complete(SECOND));
    assert!(provider.candidate(SECOND, ADDRESS).is_none());
    if matches!(release, Release::Expiration) {
        // No retire request, remote writes or round deadline can release the
        // record here. The first candidate's own expiration must wake the owner.
        until(&mut provider, &mut evidence, |p, _| p.complete(SECOND)).await?;
        assert!(provider.candidate(FIRST, ADDRESS).is_none());
    }
    provider.retire(FIRST)?;
    until(&mut provider, &mut evidence, |p, e| {
        p.complete(SECOND) && e.retired.contains(&FIRST)
    })
    .await?;
    assert!(provider.candidate(FIRST, ADDRESS).is_none());
    assert!(provider.candidate(SECOND, ADDRESS).is_some());

    assert!(!visit(&mut provider, REPLACEMENT)?.finished);
    until(&mut provider, &mut evidence, |p, _| p.complete(REPLACEMENT)).await?;
    let (epoch, operation) = evidence
        .sync(REPLACEMENT)
        .ok_or("replacement SYNC missing")?;
    assert!(epoch.diagnostic() > first_epoch.diagnostic());
    assert!(operation.diagnostic() > first_operation.diagnostic());
    assert_ne!(epoch, first_epoch);
    assert_ne!(operation, first_operation);
    provider.close_all(&mut |event| evidence.observe(event));
    service.await??;
    Ok(())
}

#[test]
fn ready_sources_drain_and_reuse_a_monitor_without_reusing_receipts() -> Result<(), Failure> {
    run_pressure_case(Release::Retirement)
}

#[test]
fn cache_expiry_wakes_a_paused_original_query() -> Result<(), Failure> {
    run_pressure_case(Release::Expiration)
}

fn run_pressure_case(release: Release) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), exercise(release)).await? })
}

#[test]
fn initialization_deadlines_wake_both_original_sources() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let directory = Directory::new()?;
            let path = directory.0.join("unavailable");
            let port: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
            let utc = port.sample()?.now.as_micros();
            let clock = Clock::new(port.clone())?;
            let mut query = Instance::new();
            let mut monitors = [Instance::new()];
            let mut provider = Provider::new(
                &mut query,
                &mut monitors,
                EndpointSource::unix_with_clock(path, port),
                clock,
                Default::default(),
                Limits {
                    peers: 1,
                    initialization: Duration::from_millis(30),
                    io_quantum: NonZeroUsize::MIN,
                    ..Limits::default()
                },
            )?;
            assert!(
                !provider
                    .visit(FIRST, utc, 0, NonZeroUsize::MIN, &mut |_| Ok(
                        VisitControl::Continue
                    ))?
                    .finished
            );
            let mut evidence = Evidence::default();
            tokio::time::timeout(
                Duration::from_secs(3),
                until(&mut provider, &mut evidence, |_, e| {
                    e.expired.contains(&Source::Queries)
                        && e.expired.contains(&Source::Monitor(FIRST))
                }),
            )
            .await??;
            assert!(!provider.complete(FIRST));
            Ok(())
        })
}
