//! Actual native MQ cursors/timers/EOF with an explicit terminal-controlled source
//! model. These checks do not claim official C or real DATASTORE interoperability.
use super::*;
use crate::local_peer::{Listener, Temporary};
use gnunet_cadet_host::{ChannelSlot, EndpointSource, Instance, Limits as NativeLimits, PortSlot};
use gnunet_service_runtime::clock::{ClockSample, ClockSubscription};
use gnunet_service_runtime::local::Stream;
use gnunet_wire::official::{
    AbsoluteTime,
    cadet::{DATA_PREFIX, Request, Response},
    datastore::{DATA_LEN, Data, Response as StoreResponse},
    fs::BlockType,
    fs_cadet::{QUERY_BYTES, Reply},
};
use std::{
    cell::Cell,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
    task::Waker,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Failure = Box<dyn std::error::Error>;
fn first_entry<'server, 'id>(
    server: &'server Server<'id, '_, Source>,
) -> Result<&'server channels::Entry<'id>, Failure> {
    server
        .entries
        .iter()
        .next()
        .ok_or_else(|| "missing serving channel".into())
}

struct FrozenClock;
impl RuntimeClock for FrozenClock {
    fn sample(&self) -> Result<ClockSample, ProtocolError> {
        Ok(ClockSample {
            now: gnunet_types::AbsoluteTime::from_micros(1_000_000),
            revision: 0,
        })
    }
    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, ProtocolError> {
        Ok(Box::new(FrozenSubscription))
    }
}
struct FrozenSubscription;
impl ClockSubscription for FrozenSubscription {
    fn poll_changed(
        &mut self,
        _cx: &mut Context<'_>,
        _revision: u64,
    ) -> Poll<Result<ClockSample, ProtocolError>> {
        Poll::Pending
    }
}
struct LogicalClock(AtomicU64);
impl RuntimeClock for LogicalClock {
    fn sample(&self) -> Result<ClockSample, ProtocolError> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, ProtocolError> {
        Ok(Box::new(FrozenSubscription))
    }
}
struct Socket {
    path: PathBuf,
    _owner: Temporary,
}
impl Socket {
    async fn new() -> Result<(Self, Listener), Failure> {
        let owner = Temporary::new()?;
        let path = owner.0.join("cadet.sock");
        let listener = Listener::bind(&path).await?;
        Ok((
            Self {
                path,
                _owner: owner,
            },
            listener,
        ))
    }
    fn endpoint(&self) -> EndpointSource {
        EndpointSource::unix(self.path.clone())
    }
}
struct Source {
    ready: Rc<Cell<bool>>,
    reads: Rc<Cell<usize>>,
    selection: Option<Selection>,
    retiring: bool,
    record: Option<OwnedFrame>,
}
impl BlockSource for Source {
    fn request_retire(&mut self) {
        self.retiring = true;
    }
    fn start(&mut self, selection: Selection) -> Result<(), source::Failure> {
        if self.selection.is_some() {
            return Err(source::Failure::operation(ProtocolError::Conflict));
        }
        self.selection = Some(selection);
        self.retiring = false;
        self.reads.set(self.reads.get() + 1);
        Ok(())
    }
    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<Result<source::Progress, source::Failure>> {
        if !self.ready.get() {
            return Poll::Pending;
        }
        let Some(selection) = self.selection.take() else {
            return Poll::Pending;
        };
        if self.retiring {
            Poll::Ready(Ok(source::Progress::Retired(source::Retired {
                selection,
                observation: self
                    .record
                    .take()
                    .map_or(source::Retirement::StorageEnd, source::Retirement::Data),
            })))
        } else if let Some(record) = self.record.take() {
            Poll::Ready(
                source::Block::from_record(record)
                    .map(source::Progress::Found)
                    .map_err(source::Failure::operation),
            )
        } else {
            Poll::Ready(Ok(source::Progress::NotFound))
        }
    }
    fn close(&mut self) -> Result<(), source::Failure> {
        self.selection = None;
        Ok(())
    }
}
fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
async fn next<'id>(server: &mut Server<'id, '_, Source>) -> Result<Step<'id>, Failure> {
    match server
        .drive(Some(Instant::now() + Duration::from_secs(3)))
        .await?
    {
        Step::WaitDeadline => Err("native serving observation timed out".into()),
        step => Ok(step),
    }
}
async fn connect<'id>(server: &mut Server<'id, '_, Source>) -> Result<(), Failure> {
    while server.client.epoch().is_none() {
        match next(server).await? {
            Step::Activity | Step::ConnectRetry { .. } => {}
            _ => return Err("unexpected event before actual attachment".into()),
        }
    }
    Ok(())
}
async fn listening<'id>(server: &mut Server<'id, '_, Source>) -> Result<Epoch<'id>, Failure> {
    loop {
        match next(server).await? {
            Step::Listening { source, .. } => return Ok(source),
            Step::Activity => {}
            _ => return Err("event before original port announcement completed".into()),
        }
    }
}
async fn partial<'id>(
    server: &mut Server<'id, '_, Source>,
    kind: TransmitKind,
) -> Result<(), Failure> {
    loop {
        if server
            .client
            .pending_transmit()
            .is_some_and(|tx| tx.kind() == kind)
        {
            return Ok(());
        }
        if !matches!(next(server).await?, Step::Activity) {
            return Err("unexpected event before original partial frame".into());
        }
    }
}
async fn frame(stream: &mut Stream) -> Result<Vec<u8>, Failure> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if length < 4 {
        return Err("short native frame".into());
    }
    let mut bytes = vec![0; length];
    bytes[..4].copy_from_slice(&header);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}
async fn response(stream: &mut Stream, response: Response<'_>) -> Result<(), Failure> {
    let mut bytes = [0; 256];
    let length = response.encode(&mut bytes)?;
    stream.write_all(&bytes[..length]).await?;
    Ok(())
}
async fn query(stream: &mut Stream, selection: Selection, credit: bool) -> Result<(), Failure> {
    response(
        stream,
        Response::ChannelCreate {
            channel: 0,
            peer: [0x77; 32],
            port: hash512(PORT_LABEL),
            options: 0,
        },
    )
    .await?;
    if credit {
        response(stream, Response::Ack { channel: 0 }).await?;
    }
    let mut bytes = [0; QUERY_BYTES];
    Query {
        block_type: selection.block_type,
        query: &selection.query,
    }
    .encode(&mut bytes)?;
    response(
        stream,
        Response::Data {
            channel: 0,
            priority: 0,
            messages: &bytes,
        },
    )
    .await
}

#[test]
fn reply_reuses_datastore_payload_and_compacts_excess_backing() -> Result<(), Failure> {
    let value = [0x49; 512];
    let selection = Selection {
        block_type: BlockType::DBLOCK,
        query: hash512(&value),
    };
    let expiration = AbsoluteTime::from_micros(1234);
    let record = StoreResponse::Data(Data {
        reservation: 0,
        kind: selection.block_type.value(),
        priority: 0,
        anonymity: 0,
        replication: 0,
        uid: 1,
        expiration,
        key: &selection.query,
        value: &value,
    });
    let len = DATA_LEN + value.len();
    for capacity in [len, len * 3] {
        let mut bytes = Vec::with_capacity(capacity);
        bytes.resize(len, 0);
        record.encode(&mut bytes)?;
        let block = source::Block::from_record(OwnedFrame::new(bytes))?;
        let payload_address = block.data()?.value.as_ptr();
        let reply = block.into_reply(selection, value.len())?;
        assert_eq!(
            Reply::decode(reply.bytes())?,
            Reply {
                block_type: selection.block_type,
                expiration,
                block: &value,
            }
        );
        if capacity == len {
            assert_eq!(reply.bytes()[REPLY_PREFIX..].as_ptr(), payload_address);
            assert_eq!(reply.retained_bytes(), len);
        } else {
            assert_ne!(reply.bytes()[REPLY_PREFIX..].as_ptr(), payload_address);
            assert_eq!(
                reply.retained_bytes(),
                DATA_PREFIX + REPLY_PREFIX + value.len()
            );
        }
    }
    Ok(())
}

#[test]
fn indexed_reply_keeps_the_workers_ciphertext_allocation() -> Result<(), Failure> {
    use super::super::{index_worker::Worker, ports};
    use crate::index::{Index, OnDemand};
    use gnunet_fs::content::{TAG_BYTES, encode_data};

    struct Store {
        record: Option<OwnedFrame>,
        admitted: bool,
    }
    impl ports::StorePort for Store {
        fn start(&mut self, _: ports::Lookup) -> Result<(), ports::Error> {
            if std::mem::replace(&mut self.admitted, true) {
                return Err(ProtocolError::Conflict.into());
            }
            Ok(())
        }
        fn poll(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<ports::LookupProgress, ports::Error>> {
            if !self.admitted {
                return Poll::Pending;
            }
            Poll::Ready(Ok(ports::LookupProgress::Complete(self.record.take())))
        }
        fn close(&mut self) -> Result<(), ports::Error> {
            self.record = None;
            Ok(())
        }
    }

    const PLAINTEXT: &[u8] = b"index-backed CADET block";
    let directory = Temporary::new()?;
    let path = directory.0.join("source");
    std::fs::write(&path, PLAINTEXT)?;
    let file_id = hash512(PLAINTEXT);
    let mut index = Index::open(directory.0.join("index"), Default::default())?;
    index.register(file_id, &path, 0, 0)?;
    let mut ciphertext = [0; PLAINTEXT.len() + TAG_BYTES];
    let encoded = encode_data(PLAINTEXT, &mut ciphertext)?;
    let query = encoded.key().query;
    let descriptor = OnDemand { file_id, offset: 0 }.encode();
    let mut worker = Worker::start(index, 1)?;
    let expiration = AbsoluteTime::from_micros(1234);
    let mut record = vec![0; DATA_LEN + descriptor.len()];
    StoreResponse::Data(Data {
        reservation: 0,
        kind: gnunet_types::BlockType::FS_ONDEMAND.0,
        priority: 0,
        anonymity: 0,
        replication: 0,
        uid: 1,
        expiration,
        key: &query,
        value: &descriptor,
    })
    .encode(&mut record)?;
    let selection = Selection {
        block_type: BlockType::DBLOCK,
        query,
    };
    let mut source = source::Datastore::new(
        Store {
            record: Some(OwnedFrame::new(record)),
            admitted: false,
        },
        Some(worker.resolver()?),
        Default::default(),
    )?;
    source.start(selection)?;
    let block = runtime()?.block_on(async {
        let progress = poll_fn(|cx| {
            loop {
                match source.poll(cx) {
                    Poll::Ready(Ok(source::Progress::Activity)) => {}
                    other => return other,
                }
            }
        })
        .await?;
        worker.join().await?;
        match progress {
            source::Progress::Found(block) => Ok(block),
            _ => Err::<_, Failure>("expected the indexed block".into()),
        }
    })?;
    let address = block.data()?.value.as_ptr();
    let frame = block.into_reply(selection, encoded.bytes().len())?;
    assert_eq!(
        Reply::decode(frame.bytes())?,
        Reply {
            block_type: BlockType::DBLOCK,
            expiration,
            block: encoded.bytes(),
        }
    );
    assert_eq!(frame.bytes()[REPLY_PREFIX..].as_ptr(), address);
    let mut buffer = frame.into_buffer();
    let (wrapped, ()) = buffer
        .input()
        .try_take_buffer_with_prefix(
            DATA_PREFIX,
            DATA_PREFIX + DATA_LEN + encoded.bytes().len(),
            |wire| gnunet_wire::official::cadet::encode_data_in_place(0, 0, wire),
        )?
        .ok_or("reply lacks its outer CADET headroom")?;
    let Request::Data { messages, .. } = Request::decode(wrapped.bytes())? else {
        return Err("expected CADET DATA".into());
    };
    assert_eq!(Reply::decode(messages)?.block.as_ptr(), address);
    Ok(())
}

#[test]
fn original_partial_reply_survives_cancel_then_retires_and_reannounces() -> Result<(), Failure> {
    let runtime = runtime()?;
    let _entered = runtime.enter();
    runtime.block_on(tokio::time::timeout(Duration::from_secs(5), async {
        let (socket, listener) = Socket::new().await?;
        let value = [0x49; 512];
        let selection = Selection {
            block_type: BlockType::DBLOCK,
            query: hash512(&value),
        };
        let record = StoreResponse::Data(Data {
            reservation: 0,
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            uid: 1,
            expiration: AbsoluteTime::NEVER,
            key: &selection.query,
            value: &value,
        });
        let mut bytes = vec![0; DATA_LEN + value.len()];
        record.encode(&mut bytes)?;
        let reads = Rc::new(Cell::new(0));
        let source = Source {
            ready: Rc::new(Cell::new(true)),
            reads: reads.clone(),
            selection: None,
            retiring: false,
            record: Some(OwnedFrame::new(bytes)),
        };
        let mut identity = Instance::new();
        let mut ports = [PortSlot::new(); 1];
        let mut channels = [ChannelSlot::new(); 2];
        let client = Client::new(
            &mut identity,
            socket.endpoint(),
            &mut ports,
            &mut channels,
            NativeLimits {
                io_slice_bytes: 1,
                ..NativeLimits::default()
            },
        )?;
        let mut server = Server::new(
            client,
            source,
            Limits {
                write_timeout: Duration::from_millis(250),
                ..Limits::default()
            },
        )?;
        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut remote, _) = accepted?;
        let old_epoch = listening(&mut server).await?;
        assert!(matches!(
            Request::decode(&frame(&mut remote).await?)?,
            Request::PortOpen { .. }
        ));
        query(&mut remote, selection, true).await?;
        partial(&mut server, TransmitKind::Data).await?;
        let channel = first_entry(&server)?.channel;
        let original = server
            .write_bound
            .as_ref()
            .ok_or("missing actual write bound")?;
        let (transmit, hard) = (original.transmit, original.hard);
        // One byte actually crossed the MQ. Canceling and further one-byte
        // writes must preserve this exact frame's original native target.
        remote.read_exact(&mut [0; 1]).await?;
        assert!(server.logical_alarm.is_some());
        server.cancel(channel)?;
        assert!(server.logical_alarm.is_none());
        for _ in 0..2 {
            assert!(matches!(next(&mut server).await?, Step::Activity));
            let bound = server.write_bound.as_ref().ok_or("lost admitted frame")?;
            assert_eq!((bound.transmit, bound.hard), (transmit, hard));
        }
        tokio::time::sleep_until(hard).await;
        let Step::Lost {
            report,
            cause: LossCause::Requested,
        } = next(&mut server).await?
        else {
            return Err("expired original reply did not physically retire".into());
        };
        assert_eq!(report.epoch, old_epoch);
        let pending = report.pending.ok_or("lost actual partial reply exposure")?;
        assert_eq!(pending.transmit, transmit);
        assert!(pending.exposed);
        assert_eq!(server.report().write_timeouts, 1);
        assert_eq!(server.report().replies_written, 0);
        assert_eq!(server.report().receipts_written, 0);
        let mut rest = Vec::new();
        remote.read_to_end(&mut rest).await?;
        assert_eq!(rest.len(), 2, "no Destroy may splice an unfinished reply");

        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut replacement, _) = accepted?;
        assert_ne!(server.client.epoch(), Some(old_epoch));
        partial(&mut server, TransmitKind::PortOpen).await?;
        let automatic = server
            .write_bound
            .as_ref()
            .ok_or("automatic PortOpen lacks bound")?;
        let (transmit, hard) = (automatic.transmit, automatic.hard);
        for _ in 0..2 {
            assert!(matches!(next(&mut server).await?, Step::Activity));
            let bound = server
                .write_bound
                .as_ref()
                .ok_or("automatic frame lost original bound")?;
            assert_eq!((bound.transmit, bound.hard), (transmit, hard));
        }
        listening(&mut server).await?;
        assert_eq!(
            Request::decode(&frame(&mut replacement).await?)?,
            Request::PortOpen {
                port: hash512(PORT_LABEL)
            }
        );
        assert_eq!(
            reads.get(),
            1,
            "loss cannot replay a settled source selection"
        );
        let closed = server.close();
        closed.native?;
        closed.source?;
        assert!(closed.pending_query.is_none());
        assert_eq!(replacement.read(&mut [0; 1]).await?, 0);
        Ok::<_, Failure>(())
    }))??;
    Ok(())
}

#[test]
fn shutdown_has_one_cleanup_bound_and_retains_actual_source_debt() -> Result<(), Failure> {
    let runtime = runtime()?;
    let _entered = runtime.enter();
    runtime.block_on(tokio::time::timeout(Duration::from_secs(5), async {
        for observe_terminal in [true, false] {
            let (socket, listener) = Socket::new().await?;
            let ready = Rc::new(Cell::new(false));
            let reads = Rc::new(Cell::new(0));
            let source = Source {
                ready: ready.clone(),
                reads: reads.clone(),
                selection: None,
                retiring: false,
                record: None,
            };
            let mut identity = Instance::new();
            let mut ports = [PortSlot::new(); 1];
            let mut channels = [ChannelSlot::new(); 2];
            let client = Client::new(
                &mut identity,
                socket.endpoint(),
                &mut ports,
                &mut channels,
                NativeLimits {
                    io_slice_bytes: 1,
                    ..NativeLimits::default()
                },
            )?;
            let mut server = Server::new(
                client,
                source,
                Limits {
                    write_timeout: Duration::from_secs(2),
                    drain_timeout: Duration::from_millis(200),
                    ..Limits::default()
                },
            )?;
            let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
            connected?;
            let (mut remote, _) = accepted?;
            listening(&mut server).await?;
            frame(&mut remote).await?;
            let selection = Selection {
                block_type: BlockType::DBLOCK,
                query: [0x23; 64],
            };
            query(&mut remote, selection, false).await?;
            while server.job.is_none() {
                assert!(matches!(next(&mut server).await?, Step::Activity));
            }
            let job = server
                .job
                .as_ref()
                .ok_or("original source admission missing")?;
            let (serial, channel) = (job.serial, job.channel);
            server.request_shutdown();
            let cleanup = server.cleanup.ok_or("missing original cleanup target")?;
            partial(&mut server, TransmitKind::PortClose).await?;
            while server.withdrawal.is_some() {
                assert!(matches!(next(&mut server).await?, Step::Activity));
                assert_eq!(server.cleanup, Some(cleanup));
            }
            assert!(matches!(
                Request::decode(&frame(&mut remote).await?)?,
                Request::PortClose { .. }
            ));
            partial(&mut server, TransmitKind::ChannelDestroy).await?;
            remote.read_exact(&mut [0; 1]).await?;
            server.request_shutdown();
            assert_eq!(
                server.cleanup,
                Some(cleanup),
                "repeat shutdown cannot renew cleanup"
            );
            tokio::time::sleep_until(cleanup).await;
            let Step::Lost {
                report,
                cause: LossCause::Requested,
            } = next(&mut server).await?
            else {
                return Err("cleanup hard limit did not physically close original MQ".into());
            };
            let pending = report
                .pending
                .ok_or("partial Destroy exposure was discarded")?;
            assert_eq!(pending.transmit.kind(), TransmitKind::ChannelDestroy);
            assert!(pending.exposed);
            assert!(server.native_stopped);
            assert!(!server.quiesced(), "source has no actual terminal yet");
            assert_eq!(server.report().drain_timeouts, 1);
            assert_eq!(server.report().write_timeouts, 0);
            assert_eq!(server.report().not_found, 0);
            assert_eq!(server.report().receipts_written, 0);
            assert_eq!(
                server
                    .job
                    .as_ref()
                    .map(|job| (job.serial, job.channel, job.selection)),
                Some((serial, channel, selection))
            );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(server.poll(&mut cx, None).is_pending());
            let mut rest = Vec::new();
            remote.read_to_end(&mut rest).await?;
            assert!(
                rest.is_empty(),
                "the timed-out Destroy must not finish after hard close"
            );
            if observe_terminal {
                ready.set(true);
                let Step::SourceRetired {
                    query,
                    channel: actual,
                    retired,
                } = next(&mut server).await?
                else {
                    return Err(
                        "original source terminal was not retained after native close".into(),
                    );
                };
                assert_eq!(
                    (query, actual, retired.selection),
                    (serial, channel, selection)
                );
                assert!(matches!(
                    retired.observation,
                    source::Retirement::StorageEnd
                ));
                assert!(matches!(next(&mut server).await?, Step::Quiesced));
            }
            let closed = server.close();
            assert!(closed.native?.is_none());
            closed.source?;
            assert_eq!(
                closed
                    .pending_query
                    .map(|job| (job.query, job.channel, job.selection)),
                (!observe_terminal).then_some((serial, channel, selection))
            );
            assert_eq!(reads.get(), 1);
        }
        Ok::<_, Failure>(())
    }))??;
    Ok(())
}

#[test]
fn reconnected_wire_channel_cannot_receive_the_original_source_result() -> Result<(), Failure> {
    let runtime = runtime()?;
    let _entered = runtime.enter();
    runtime.block_on(tokio::time::timeout(Duration::from_secs(5), async {
        let (socket, listener) = Socket::new().await?;
        let value = [0x57; 16];
        let selection = Selection {
            block_type: BlockType::DBLOCK,
            query: hash512(&value),
        };
        let record = StoreResponse::Data(Data {
            reservation: 0,
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            uid: 1,
            expiration: AbsoluteTime::NEVER,
            key: &selection.query,
            value: &value,
        });
        let mut bytes = vec![0; DATA_LEN + value.len()];
        record.encode(&mut bytes)?;
        let ready = Rc::new(Cell::new(false));
        let reads = Rc::new(Cell::new(0));
        let source = Source {
            ready: ready.clone(),
            reads: reads.clone(),
            selection: None,
            retiring: false,
            record: Some(OwnedFrame::new(bytes)),
        };
        let mut identity = Instance::new();
        let mut ports = [PortSlot::new(); 1];
        let mut channels = [ChannelSlot::new(); 2];
        let client = Client::new(
            &mut identity,
            socket.endpoint(),
            &mut ports,
            &mut channels,
            NativeLimits {
                io_slice_bytes: 1,
                ..NativeLimits::default()
            },
        )?;
        let mut server = Server::new(
            client,
            source,
            Limits {
                write_timeout: Duration::from_millis(250),
                ..Limits::default()
            },
        )?;
        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut original, _) = accepted?;
        listening(&mut server).await?;
        frame(&mut original).await?;
        query(&mut original, selection, false).await?;
        while server.job.is_none() {
            assert!(matches!(next(&mut server).await?, Step::Activity));
        }
        let old = server.job.as_ref().ok_or("missing original query")?;
        let (serial, channel) = (old.serial, old.channel);
        server.cancel(channel)?;
        partial(&mut server, TransmitKind::ChannelDestroy).await?;
        original.read_exact(&mut [0; 1]).await?;
        let hard = server
            .write_bound
            .as_ref()
            .ok_or("missing Destroy bound")?
            .hard;
        tokio::time::sleep_until(hard).await;
        let Step::Lost { report, .. } = next(&mut server).await? else {
            return Err("original pending Destroy did not retire".into());
        };
        assert_eq!(report.epoch, channel.epoch());
        assert!(server.job.is_some());
        assert!(!server.stopping);
        let mut tail = Vec::new();
        original.read_to_end(&mut tail).await?;
        assert!(tail.is_empty());

        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut replacement, _) = accepted?;
        listening(&mut server).await?;
        frame(&mut replacement).await?;
        let new_selection = Selection {
            query: [0x92; 64],
            ..selection
        };
        query(&mut replacement, new_selection, false).await?;
        while !server.entries.iter().any(|entry| entry.packet.is_some()) {
            assert!(matches!(next(&mut server).await?, Step::Activity));
        }
        let new_channel = first_entry(&server)?.channel;
        assert_eq!(channel.wire_id(), new_channel.wire_id());
        assert_ne!(channel, new_channel);
        assert_eq!(reads.get(), 1, "the original source owner is still busy");
        ready.set(true);
        let Step::SourceRetired {
            query,
            channel: actual,
            retired,
        } = next(&mut server).await?
        else {
            return Err("original DATA lost its original query ownership".into());
        };
        assert_eq!(
            (query, actual, retired.selection),
            (serial, channel, selection)
        );
        let source::Retirement::Data(record) = retired.observation else {
            return Err("original terminal DATA was replaced by an invented negative".into());
        };
        let StoreResponse::Data(data) = StoreResponse::decode(record.bytes())? else {
            return Err("original source DATA frame was lost".into());
        };
        assert_eq!((*data.key, data.value), (selection.query, value.as_slice()));
        assert_eq!(server.report().retired_completions, 1);
        assert_eq!(server.report().replies_written, 0);
        let entry = first_entry(&server)?;
        assert_eq!(entry.channel, new_channel);
        assert!(entry.reply.is_none());
        assert!(!entry.working);
        assert!(entry.packet.is_some());
        assert_eq!(
            reads.get(),
            1,
            "retirement must not admit the new query early"
        );
        let closed = server.close();
        closed.native?;
        closed.source?;
        assert!(closed.pending_query.is_none());
        Ok::<_, Failure>(())
    }))??;
    Ok(())
}

#[test]
fn frozen_logical_clock_cannot_retain_a_reply_without_send_credit() -> Result<(), Failure> {
    let runtime = runtime()?;
    let _entered = runtime.enter();
    runtime.block_on(tokio::time::timeout(Duration::from_secs(5), async {
        let (socket, listener) = Socket::new().await?;
        let clock: Arc<dyn RuntimeClock> = Arc::new(FrozenClock);
        let value = [0x63; 16];
        let selection = Selection {
            block_type: BlockType::DBLOCK,
            query: hash512(&value),
        };
        let record = StoreResponse::Data(Data {
            reservation: 0,
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            uid: 1,
            expiration: AbsoluteTime::NEVER,
            key: &selection.query,
            value: &value,
        });
        let mut bytes = vec![0; DATA_LEN + value.len()];
        record.encode(&mut bytes)?;
        let reads = Rc::new(Cell::new(0));
        let source = Source {
            ready: Rc::new(Cell::new(true)),
            reads: reads.clone(),
            selection: None,
            retiring: false,
            record: Some(OwnedFrame::new(bytes)),
        };
        let mut identity = Instance::new();
        let mut ports = [PortSlot::new(); 1];
        let mut channels = [ChannelSlot::new(); 2];
        let client = Client::new(
            &mut identity,
            EndpointSource::unix_with_clock(socket.path.clone(), clock.clone()),
            &mut ports,
            &mut channels,
            NativeLimits {
                io_slice_bytes: 1,
                ..NativeLimits::default()
            },
        )?;
        let mut server = Server::new(
            client,
            source,
            Limits {
                idle_timeout: Duration::from_millis(200),
                write_timeout: Duration::from_secs(2),
                drain_timeout: Duration::from_millis(200),
                ..Limits::default()
            },
        )?;
        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut remote, _) = accepted?;
        listening(&mut server).await?;
        frame(&mut remote).await?;
        query(&mut remote, selection, false).await?;
        while !server.entries.iter().any(|entry| entry.reply.is_some()) {
            assert!(matches!(next(&mut server).await?, Step::Activity));
        }
        let entry = first_entry(&server)?;
        let channel = entry.channel;
        let idle_hard = entry.hard();
        assert_eq!(server.client.channel_info(channel)?.send_credit, 0);
        assert!(server.client.pending_transmit().is_none());
        assert!(server.write_bound.is_none());
        assert!(server.logical_alarm.is_some());
        assert!(matches!(next(&mut server).await?, Step::Activity));
        assert!(server.logical_alarm.is_none());
        let entry = first_entry(&server)?;
        assert!(entry.closing());
        let cleanup = entry.hard();
        assert_eq!(cleanup, idle_hard + server.limits.drain_timeout);
        partial(&mut server, TransmitKind::ChannelDestroy).await?;
        remote.read_exact(&mut [0; 1]).await?;
        server.cancel(channel)?;
        assert_eq!(
            first_entry(&server)?.hard(),
            cleanup,
            "cancel must not renew channel drain"
        );
        tokio::time::sleep_until(cleanup).await;
        let Step::Lost {
            report,
            cause: LossCause::Requested,
        } = next(&mut server).await?
        else {
            return Err("credit-starved reply did not reach actual bounded MQ retirement".into());
        };
        let pending = report
            .pending
            .ok_or("actual partial Destroy lost its exposure")?;
        assert_eq!(pending.transmit.kind(), TransmitKind::ChannelDestroy);
        assert!(pending.exposed);
        assert_eq!(clock.sample()?.now, AbsoluteTime::from_micros(1_000_000));
        assert_eq!(server.report().idle_expirations, 1);
        assert_eq!(server.report().drain_timeouts, 1);
        assert_eq!(server.report().replies_written, 0);
        assert_eq!(server.report().receipts_written, 0);
        assert!(
            !server.stopping,
            "a local channel timeout must permit service recovery"
        );
        let mut tail = Vec::new();
        remote.read_to_end(&mut tail).await?;
        assert!(tail.is_empty());
        assert_eq!(reads.get(), 1);
        let closed = server.close();
        closed.native?;
        closed.source?;
        assert!(closed.pending_query.is_none());
        Ok::<_, Failure>(())
    }))??;
    Ok(())
}

#[test]
fn shared_logical_alarm_expires_only_due_channels_across_rollback() -> Result<(), Failure> {
    let runtime = runtime()?;
    let _entered = runtime.enter();
    runtime.block_on(tokio::time::timeout(Duration::from_secs(5), async {
        let (socket, listener) = Socket::new().await?;
        let clock = Arc::new(LogicalClock(AtomicU64::new(1_000_000)));
        let mut identity = Instance::new();
        let mut ports = [PortSlot::new(); 1];
        let mut channels = [ChannelSlot::new(); 2];
        let client = Client::new(
            &mut identity,
            EndpointSource::unix_with_clock(socket.path.clone(), clock.clone()),
            &mut ports,
            &mut channels,
            NativeLimits::default(),
        )?;
        let source = Source {
            ready: Rc::new(Cell::new(false)),
            reads: Rc::new(Cell::new(0)),
            selection: None,
            retiring: false,
            record: None,
        };
        let mut server = Server::new(
            client,
            source,
            Limits {
                idle_timeout: Duration::from_secs(10),
                ..Limits::default()
            },
        )?;
        let (connected, accepted) = tokio::join!(connect(&mut server), listener.accept());
        connected?;
        let (mut remote, _) = accepted?;
        listening(&mut server).await?;
        frame(&mut remote).await?;
        for (channel, at) in [(0, 1_000_000), (1, 2_000_000)] {
            clock.0.store(at, Ordering::Relaxed);
            response(
                &mut remote,
                Response::ChannelCreate {
                    channel,
                    peer: [0x77; 32],
                    port: hash512(PORT_LABEL),
                    options: 0,
                },
            )
            .await?;
            while server.entries.len() <= channel as usize {
                assert!(matches!(next(&mut server).await?, Step::Activity));
            }
        }
        let old = first_entry(&server)?.channel;
        let newer = server
            .entries
            .iter()
            .nth(1)
            .ok_or("missing second channel")?
            .channel;
        let check = |server: &mut Server<'_, '_, Source>| {
            let mut cx = Context::from_waker(Waker::noop());
            server.expire(&mut cx)
        };
        clock.0.store(11_000_000, Ordering::Relaxed);
        assert!(check(&mut server)?);
        assert!(
            server
                .entries
                .find(old)
                .ok_or("missing old channel")?
                .1
                .closing()
        );
        assert!(
            !server
                .entries
                .find(newer)
                .ok_or("missing newer channel")?
                .1
                .closing()
        );
        clock.0.store(9_000_000, Ordering::Relaxed);
        assert!(!check(&mut server)?);
        assert_eq!(server.report().idle_expirations, 1);
        clock.0.store(12_000_000, Ordering::Relaxed);
        assert!(check(&mut server)?);
        assert_eq!(server.report().idle_expirations, 2);
        let closed = server.close();
        closed.native?;
        closed.source?;
        Ok::<_, Failure>(())
    }))??;
    Ok(())
}

#[test]
fn constructor_rejects_idle_forever_overflow_and_submicrosecond_cycles() -> Result<(), Failure> {
    for timeout in [
        Duration::MAX,
        Duration::from_micros(u64::MAX),
        Duration::from_micros(u64::MAX - 1),
        Duration::from_nanos(999),
        Duration::ZERO,
    ] {
        let mut identity = Instance::new();
        let mut ports = [PortSlot::new(); 1];
        let mut channels = [ChannelSlot::new(); 2];
        let client = Client::new(
            &mut identity,
            EndpointSource::unix_with_clock(
                std::env::temp_dir().join("gnrs-unused-fs-idle.sock"),
                Arc::new(FrozenClock),
            ),
            &mut ports,
            &mut channels,
            NativeLimits::default(),
        )?;
        let source = Source {
            ready: Rc::new(Cell::new(false)),
            reads: Rc::new(Cell::new(0)),
            selection: None,
            retiring: false,
            record: None,
        };
        assert!(
            Server::new(
                client,
                source,
                Limits {
                    idle_timeout: timeout,
                    ..Limits::default()
                }
            )
            .is_err(),
            "invalid idle cycle {timeout:?} was admitted"
        );
    }
    Ok(())
}
