use super::{Bound, Confirmation, Failure, Fault, Pending, State, Verifier, namestore};
use crate::{
    metrics::Counter,
    nonce,
    owner::{Event, Identities, Limits, Owner, Sources},
    publish,
};
use gnunet_client_host::EndpointSource;
use gnunet_gnsrecord::{RECORD_HEADER_LEN, RecordData, RecordFlags, RecordType, serialize};
use gnunet_namecache_client_host as namecache;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::AbsoluteTime;
use gnunet_wire::official::{
    MessageHeader, OwnedFrame,
    identity::SecretKeyView,
    namestore::{CString, Filter, Records, Request, Response},
};
use gnunet_zonemaster::schedule;
use std::{
    future::poll_fn,
    io,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::oneshot,
};

// Synthetic typed key used only in these fixtures.
const ZONE: [u8; 36] = [
    0, 1, 0, 20, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3,
];
const LABEL: &[u8] = b"alpha";
const BUDGET: Duration = Duration::from_secs(5);
const RECORD_BYTES: usize = (2 * (RECORD_HEADER_LEN + 4)).next_power_of_two();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Current,
    Changed,
    Unknown,
    Rejected,
}

struct Case {
    found: i16,
    addresses: Option<(u8, u8)>,
    label: &'static [u8],
    verdict: Verdict,
}

impl Case {
    const fn new(found: i16, addresses: Option<(u8, u8)>, verdict: Verdict) -> Self {
        Self {
            found,
            addresses,
            label: LABEL,
            verdict,
        }
    }
}

const CASES: [Case; 7] = [
    Case::new(1, Some((1, 40)), Verdict::Current),
    Case::new(1, Some((2, 40)), Verdict::Changed),
    Case::new(1, Some((1, 41)), Verdict::Changed),
    Case::new(1, None, Verdict::Changed),
    Case::new(0, None, Verdict::Changed),
    Case::new(-1, None, Verdict::Unknown),
    Case {
        label: b"unrelated",
        ..Case::new(1, Some((1, 40)), Verdict::Rejected)
    },
];

fn invalid(error: Fault) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn mixed_records(
    output: &mut [u8; RECORD_BYTES],
    private_address: u8,
    public_address: u8,
) -> Result<Records<'_>, Fault> {
    let private = [192, 0, 2, private_address];
    let public = [192, 0, 2, public_address];
    let relative = RecordFlags::RELATIVE_EXPIRATION;
    let size = serialize(
        &[
            RecordData {
                expiration_time: 1_000_000,
                record_type: RecordType::A,
                flags: relative.union(RecordFlags::PRIVATE),
                data: &private,
            },
            RecordData {
                expiration_time: 3_000_000,
                record_type: RecordType::A,
                flags: relative,
                data: &public,
            },
        ],
        output,
    )?;
    Records::new(&output[..size], 2)
}

async fn read_frame(socket: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    let mut frame = vec![0; MessageHeader::decode(&header).map_err(invalid)?.size()];
    frame[..header.len()].copy_from_slice(&header);
    socket.read_exact(&mut frame[header.len()..]).await?;
    Ok(frame)
}

async fn send(socket: &mut UnixStream, reply: Response<'_>) -> io::Result<()> {
    let mut frame = vec![0; reply.encoded_len().map_err(invalid)?];
    reply.encode(&mut frame).map_err(invalid)?;
    socket.write_all(&frame).await
}

async fn namestore_peer(listener: UnixListener, finished: oneshot::Receiver<()>) -> io::Result<()> {
    let (mut inventory, _) = listener.accept().await?;
    let frame = read_frame(&mut inventory).await?;
    let Request::IterateStart {
        rid, zone: None, ..
    } = Request::decode(&frame).map_err(invalid)?
    else {
        return Err(invalid(Fault::Malformed));
    };
    let zone = SecretKeyView::new(&ZONE).map_err(invalid)?;
    let label = CString::new(LABEL).map_err(invalid)?;
    let mut bytes = [0; RECORD_BYTES];
    send(
        &mut inventory,
        Response::Records {
            rid,
            zone,
            label,
            expires: AbsoluteTime::from_micros(42),
            records: mixed_records(&mut bytes, 1, 40).map_err(invalid)?,
        },
    )
    .await?;

    let (mut lookup, _) = listener.accept().await?;
    for case in CASES {
        let frame = read_frame(&mut lookup).await?;
        let Request::Lookup {
            rid,
            zone: requested_zone,
            label: requested_label,
            filter,
            unused: 0,
        } = Request::decode(&frame).map_err(invalid)?
        else {
            return Err(invalid(Fault::Malformed));
        };
        if requested_zone.expose_serialized() != &ZONE
            || requested_label.bytes() != LABEL
            || filter != Filter::NONE.bits()
        {
            return Err(invalid(Fault::Authentication));
        }
        let records = match case.addresses {
            Some((private, public)) => mixed_records(&mut bytes, private, public),
            None => Records::empty(),
        }
        .map_err(invalid)?;
        send(
            &mut lookup,
            Response::Lookup {
                rid,
                zone,
                label: CString::new(case.label).map_err(invalid)?,
                found: case.found,
                reserved: 0,
                records,
            },
        )
        .await?;
    }
    finished.await.map_err(io::Error::other)
}

async fn exercise() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let socket_path = scratch.path().join("namestore");
    let listener = UnixListener::bind(&socket_path)?;
    let (complete, finished) = oneshot::channel();
    let peer = tokio::spawn(namestore_peer(listener, finished));

    let endpoint = namestore::EndpointSource::unix(socket_path);
    let clock = endpoint.clock();
    let instance = namestore::Instance::new();
    let limits = namestore::Limits::default();
    let bounds = Bound::after(clock.sample()?.now.as_micros(), BUDGET)?;
    let mut inventory = namestore::ZoneIterator::new(
        &instance,
        endpoint.duplicate()?,
        None,
        Filter::INCLUDE_MAINTENANCE.bits(),
        bounds.expires,
        limits,
    )?;
    let reply = loop {
        match inventory.drive(Some(bounds.hard)).await? {
            namestore::Progress::Record { reply, .. } => break reply,
            namestore::Progress::WaitDeadline => return Err(Fault::Deadline.into()),
            namestore::Progress::Lost { cause, .. } => {
                return Err(format!("inventory lost: {cause:?}").into());
            }
            _ => {}
        }
    };
    let Response::Records { zone, label, .. } = reply.view()? else {
        return Err(Fault::Malformed.into());
    };
    let zone = namestore::SecretKey::from_serialized(zone.expose_serialized())?;
    let label = label.bytes().to_vec();
    let mut pending = Pending {
        received: clock.sample()?.now.as_micros(),
        reply,
        bounds,
        authority: State::Unchecked,
    };
    let mut verifier = Verifier::new(&instance, endpoint, limits);
    for case in CASES {
        pending.authority = verifier.start(&zone, &label, pending.bounds)?;
        let verdict = loop {
            break match poll_fn(|cx| verifier.poll(cx, &pending)).await {
                Ok(Confirmation::Activity) => continue,
                Ok(Confirmation::Current) => Verdict::Current,
                Ok(Confirmation::Changed) => Verdict::Changed,
                Err(error) if error.downcast_ref::<Fault>() == Some(&Fault::NotReady) => {
                    Verdict::Unknown
                }
                Err(error)
                    if case.verdict != Verdict::Rejected
                        || error.downcast_ref::<Fault>() == Some(&Fault::Deadline) =>
                {
                    return Err(error);
                }
                Err(_) => Verdict::Rejected,
            };
        };
        if verdict != case.verdict {
            return Err(format!(
                "expected {:?} for found={}, received {verdict:?}",
                case.verdict, case.found
            )
            .into());
        }
    }
    complete
        .send(())
        .map_err(|()| "NAMESTORE test peer closed early")?;
    peer.await??;
    Ok(())
}

#[test]
fn ordinary_lookup_confirms_only_current_private_records() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(BUDGET, exercise()).await? })
}

enum Outage {
    Dht,
    Namecache,
}

struct Publisher {
    clock: Arc<dyn RuntimeClock>,
    attempts: Vec<publish::Put>,
    next: Option<publish::Event>,
    cache_readback: Option<oneshot::Receiver<()>>,
}

impl publish::Port for Publisher {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        Arc::clone(&self.clock)
    }

    fn put(&mut self, input: publish::Put) -> Result<(), Failure> {
        if self.next.is_some() {
            return Err(Fault::Conflict.into());
        }
        let job = input.job;
        self.next = Some(match (&mut self.cache_readback, self.attempts.len()) {
            (Some(readback), 0) => {
                readback
                    .try_recv()
                    .map_err(|_| "PUT before successful cache readback")?;
                publish::Event::Submitted { job }
            }
            (None, 0) => publish::Event::Lost {
                job,
                disposition: publish::LossDisposition::Dependency,
                error: Some(Fault::Unavailable.into()),
            },
            (None, 1) => publish::Event::Submitted { job },
            _ => return Err("unexpected additional PUT".into()),
        });
        self.attempts.push(input);
        Ok(())
    }

    fn poll_native_guard(
        &mut self,
        _: &mut Context<'_>,
    ) -> Option<Result<publish::Event, Failure>> {
        None
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<Result<publish::Event, Failure>> {
        self.next
            .take()
            .map_or(Poll::Pending, |event| Poll::Ready(Ok(event)))
    }

    fn stop(&mut self, _: schedule::Job) -> Result<(), Failure> {
        Ok(())
    }

    fn close(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn take_settled(&mut self) -> Option<publish::Event> {
        self.next.take()
    }
}

// Lifetime/4 exceeds the whole test budget, so a periodic inventory cannot
// mask a missing loss-triggered retry.
const RECOVERY_TTL: u64 = 60_000_000;

async fn inventory_round(
    listener: &UnixListener,
    expires: AbsoluteTime,
) -> io::Result<(UnixStream, u32)> {
    let (mut socket, _) = listener.accept().await?;
    let frame = read_frame(&mut socket).await?;
    let Request::IterateStart {
        rid, zone: None, ..
    } = Request::decode(&frame).map_err(invalid)?
    else {
        return Err(invalid(Fault::Malformed));
    };
    let mut bytes = [0; RECORD_BYTES];
    let len = serialize(
        &[
            RecordData {
                expiration_time: expires.as_micros(),
                record_type: RecordType::A,
                flags: RecordFlags::PRIVATE,
                data: &[192, 0, 2, 1],
            },
            RecordData {
                expiration_time: RECOVERY_TTL,
                record_type: RecordType::A,
                flags: RecordFlags::RELATIVE_EXPIRATION,
                data: &[192, 0, 2, 40],
            },
        ],
        &mut bytes,
    )
    .map_err(invalid)?;
    send(
        &mut socket,
        Response::Records {
            rid,
            zone: SecretKeyView::new(&ZONE).map_err(invalid)?,
            label: CString::new(LABEL).map_err(invalid)?,
            expires,
            records: Records::new(&bytes[..len], 2).map_err(invalid)?,
        },
    )
    .await?;
    Ok((socket, rid))
}

async fn cache_reply(
    socket: &mut UnixStream,
    reply: namecache::ipc::Response<'_>,
) -> io::Result<()> {
    let mut frame = vec![0; reply.encoded_len().map_err(invalid)?];
    reply.encode(&mut frame).map_err(invalid)?;
    socket.write_all(&frame).await
}

async fn cache_lookup(socket: &mut UnixStream) -> io::Result<(namecache::OwnedSignedFrame, u32)> {
    use namecache::ipc::{Request, Response};
    let cache = read_frame(socket).await?;
    let Request::Cache { rid, block, .. } = Request::decode(&cache).map_err(invalid)? else {
        return Err(invalid(Fault::Malformed));
    };
    let signed = namecache::OwnedSignedFrame::verify_owned(OwnedFrame::new(block.to_vec()))
        .map_err(invalid)?;
    cache_reply(
        socket,
        Response::Cache {
            rid,
            result: namecache::ipc::OK,
        },
    )
    .await?;
    let lookup = read_frame(socket).await?;
    let Request::Lookup { rid, query } = Request::decode(&lookup).map_err(invalid)? else {
        return Err(invalid(Fault::Malformed));
    };
    if signed.block().query().map_err(invalid)? != *query {
        return Err(invalid(Fault::Authentication));
    }
    Ok((signed, rid))
}

async fn namecache_peer(
    listener: UnixListener,
    read_back: oneshot::Sender<()>,
) -> io::Result<UnixStream> {
    let (mut initial, _) = listener.accept().await?;
    let (original, _) = cache_lookup(&mut initial).await?;
    drop(initial);

    let (mut recovery, _) = listener.accept().await?;
    let (recovered, rid) = cache_lookup(&mut recovery).await?;
    if recovered.expiration() <= original.expiration()
        || recovered.block().query().map_err(invalid)?
            != original.block().query().map_err(invalid)?
    {
        return Err(invalid(Fault::Stale));
    }
    cache_reply(
        &mut recovery,
        namecache::ipc::Response::Lookup {
            rid,
            expiration: AbsoluteTime::from_micros(recovered.expiration()),
            block: recovered.bytes(),
        },
    )
    .await?;
    read_back.send(()).map_err(|()| invalid(Fault::Closed))?;
    Ok(recovery)
}

async fn inventory_recovery(outage: Outage) -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let inventory_path = scratch.path().join("inventory");
    let monitor_path = scratch.path().join("monitor");
    let inventory_listener = UnixListener::bind(&inventory_path)?;
    let monitor_listener = UnixListener::bind(&monitor_path)?;
    let monitor = EndpointSource::unix(monitor_path);
    let clock = monitor.clock();
    let expires = AbsoluteTime::from_micros(clock.sample()?.now.as_micros() + RECOVERY_TTL);
    let (allow_end, loss_observed) = oneshot::channel();
    let inventory_peer = tokio::spawn(async move {
        let (mut initial, rid) = inventory_round(&inventory_listener, expires).await?;
        loss_observed.await.map_err(io::Error::other)?;
        send(&mut initial, Response::End { rid }).await?;
        let (mut recovery, rid) = inventory_round(&inventory_listener, expires).await?;
        send(&mut recovery, Response::End { rid }).await?;
        Ok::<_, io::Error>([initial, recovery])
    });
    let monitor_peer = tokio::spawn(async move {
        let (mut socket, _) = monitor_listener.accept().await?;
        let frame = read_frame(&mut socket).await?;
        if !matches!(
            Request::decode(&frame).map_err(invalid)?,
            Request::MonitorStart {
                zone: None,
                iterate_first: 0,
                ..
            }
        ) {
            return Err(invalid(Fault::Malformed));
        }
        send(&mut socket, Response::MonitorSync).await?;
        Ok(socket)
    });

    let inventory = EndpointSource::unix_with_clock(inventory_path, Arc::clone(&clock));
    let (cache_source, cache_peer, cache_readback) = match outage {
        Outage::Dht => (None, None, None),
        Outage::Namecache => {
            let path = scratch.path().join("cache");
            let listener = UnixListener::bind(&path)?;
            let (finished, readback) = oneshot::channel();
            (
                Some(EndpointSource::unix_with_clock(path, Arc::clone(&clock))),
                Some(tokio::spawn(namecache_peer(listener, finished))),
                Some(readback),
            )
        }
    };
    let mut publisher = Publisher {
        clock: Arc::clone(&clock),
        attempts: Vec::new(),
        next: None,
        cache_readback,
    };
    let namestore = namestore::Instance::new();
    let cache = namecache::Instance::new();
    let mut owner = Owner::new(
        Identities {
            namestore: &namestore,
            cache: &cache,
        },
        Sources {
            monitor,
            inventory,
            cache: cache_source,
            publish: &mut publisher,
        },
        clock,
        schedule::Limits {
            jobs: 8,
            labels: 16,
            ..Default::default()
        },
        Limits {
            workers: 1,
            worker_queue: 1,
            batch: 1,
            monitor_credit: 1,
            publications: 1,
            ..Default::default()
        },
        nonce::Config::new(scratch.path().join("nonce"), 4)?,
    )?;
    let mut allow_end = Some(allow_end);
    let mut submitted = false;
    while !submitted || owner.inventory.is_some() || !owner.jobs.is_empty() {
        match owner.drive().await? {
            Event::Failure(error)
                if match outage {
                    Outage::Dht => error.downcast_ref::<Fault>() == Some(&Fault::Unavailable),
                    Outage::Namecache => error.to_string().contains("NAMECACHE source loss: Eof"),
                } =>
            {
                assert!(owner.inventory.is_some());
                allow_end
                    .take()
                    .ok_or("duplicate dependency loss")?
                    .send(())
                    .map_err(|()| "initial inventory closed before dependency loss")?;
            }
            Event::Failure(error) => return Err(error),
            Event::Submitted => submitted = true,
            _ => {}
        }
    }
    assert!(allow_end.is_none());
    let metrics = owner.metrics();
    assert_eq!(metrics.values()[Counter::Iterations as usize], 2);
    assert_eq!(metrics.values()[Counter::Monitor as usize], 0);
    assert_eq!(metrics.values()[Counter::MonitorErrors as usize], 0);
    let stop = owner.stop();
    assert!(stop.failures.is_empty(), "{:?}", stop.failures);
    drop(owner);
    match (outage, publisher.attempts.as_slice()) {
        (Outage::Dht, [failed, recovered]) => {
            assert_ne!(failed.job, recovered.job);
            assert_eq!(failed.public.query(), recovered.public.query());
            assert!(failed.public.expires() < recovered.public.expires());
        }
        (Outage::Namecache, [_]) => {}
        _ => return Err("unexpected PUT count".into()),
    }
    let _inventory_sockets = inventory_peer.await??;
    let _monitor_socket = monitor_peer.await??;
    if let Some(cache) = cache_peer {
        let _cache_socket = cache.await??;
    }
    Ok(())
}

#[test]
fn transient_dht_loss_reconciles_after_live_inventory_without_monitor_edit() -> Result<(), Failure>
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(BUDGET, inventory_recovery(Outage::Dht)).await? })
}

#[test]
fn namecache_readback_loss_delays_publication_until_fresh_cache_readback() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(BUDGET, inventory_recovery(Outage::Namecache)).await?
        })
}
