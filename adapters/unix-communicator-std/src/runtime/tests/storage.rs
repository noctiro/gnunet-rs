//! Exercise outstanding MQ writes while retained queue and callback rows move.
use super::*;
use gnunet_wire::official::{MessageHeader, message_type::TRANSPORT_INCOMING_MSG_ACK};

const SLICE: usize = 7;

struct Fixture<'id> {
    runtime: Runtime<'id>,
    service: UnixStream,
    _pils: UnixStream,
    native: PathBuf,
    dir: Directory,
    trace: Trace,
}

impl<'id> Fixture<'id> {
    async fn connect(
        instance: &'id Instance,
        pils_instance: &'id mut gnunet_pils::client::Instance,
    ) -> Result<Self, Failure> {
        let dir = Directory::new()?;
        let transport_path = dir.0.join("transport");
        let listener = UnixListener::bind(&transport_path)?;
        let pils_path = dir.0.join("pils");
        let pils_listener = UnixListener::bind(&pils_path)?;
        let native = dir.0.join("native");
        let clock: Arc<dyn RuntimeClock> = Arc::new(gnunet_service_runtime::clock::SystemClock);
        let mut runtime = Runtime::bind(
            instance,
            pils_instance,
            Sources {
                transport: EndpointSource::unix_with_clock(transport_path, clock.clone()),
                pils: EndpointSource::unix_with_clock(pils_path, clock),
            },
            native.as_os_str().as_bytes(),
            Limits {
                queues: 2,
                incoming: 2,
                io_slice: SLICE,
                ..Limits::default()
            },
        )?;
        let mut trace = Trace::default();
        poll_fn(|cx| runtime.poll_connect(cx, &mut |event| trace.observe(event))).await?;
        let (mut service, _) = listener.accept().await?;
        let now = runtime.clock.sample()?.now.as_micros();
        let producer = gnunet_pils::Service::<4096>::new(
            gnunet_pils::MasterKey::from_seed([17; 32]),
            runtime.limits.profile,
            now,
            gnunet_hello::Limits {
                maximum_input_bytes: 4096,
                maximum_address_bytes: 2048,
                maximum_addresses: 16,
            },
        )?;
        while runtime.pils.epoch().is_none() {
            poll_fn(|cx| runtime.poll_pils(cx, now, &mut |event| trace.observe(event))).await?;
        }
        let (mut pils, _) = pils_listener.accept().await?;
        pils.write_all(producer.announcement()).await?;
        identity(&mut runtime, &mut trace).await?;
        setup(&mut runtime, &mut service, &mut trace).await?;
        Ok(Self {
            runtime,
            service,
            _pils: pils,
            native,
            dir,
            trace,
        })
    }

    async fn command(&mut self, frame: &[u8]) -> Result<(), Failure> {
        self.service.write_all(frame).await?;
        input(&mut self.runtime, &mut self.trace).await?;
        let now = self.runtime.clock.sample()?.now.as_micros();
        check(
            self.runtime
                .dispatch(now, &mut |event| self.trace.observe(event))?,
        )
    }

    async fn add_queue(&mut self, address: &Path) -> Result<u32, Failure> {
        self.command(&create(address)?).await?;
        flush(&mut self.runtime, &mut self.trace).await?;
        let id = queue_id(&read_frame(&mut self.service).await?)?;
        check(matches!(
            Request::decode(&read_frame(&mut self.service).await?)?,
            Request::Created(_, true)
        ))?;
        Ok(id)
    }

    async fn read_datagram(&mut self) -> Result<(), Failure> {
        let now = self.runtime.clock.sample()?.now.as_micros();
        poll_fn(|cx| self.runtime.poll_network(cx, now, &mut |_| {})).await?;
        check(self.runtime.incoming(now, &mut |_| {})?)
    }

    async fn read_flow(&mut self, expected: &[u8]) -> Result<[u8; 8], Failure> {
        match Request::decode(&read_frame(&mut self.service).await?)? {
            Request::Incoming {
                flow_control: true,
                flow_id,
                peer: PEER,
                message,
                ..
            } if message == expected => Ok(flow_id),
            _ => Err("expected INCOMING frame for the original datagram".into()),
        }
    }

    async fn receive_flow(&mut self, flow: [u8; 8]) -> Result<(), Failure> {
        let mut reply = [0; 48];
        MessageHeader::from_total_size(TRANSPORT_INCOMING_MSG_ACK, reply.len())?
            .encode(&mut reply)?;
        reply[8..16].copy_from_slice(&flow);
        reply[16..].copy_from_slice(&PEER);
        self.command(&reply).await
    }
}

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), test).await? })
}

#[test]
fn partial_send_ack_survives_queue_removal_and_reuse() -> Result<(), Failure> {
    run(async {
        let instance = Instance::new();
        let mut pils_instance = gnunet_pils::client::Instance::new();
        let mut f = Fixture::connect(&instance, &mut pils_instance).await?;
        let idle = f.dir.0.join("idle");
        let destination = f.dir.0.join("destination");
        let datagram = UnixDatagram::bind(&destination)?;
        let idle_id = f.add_queue(&idle).await?;
        let live_id = f.add_queue(&destination).await?;
        let message = [0, 5, 0, 0, 0x42];
        f.command(&send(live_id, NEW_MID, &message)?).await?;
        let now = f.runtime.clock.sample()?.now.as_micros();
        check(f.runtime.attempt_send(now, &mut |_| {})?)?;
        let mut packet = [0; 128];
        let len = datagram.recv(&mut packet).await?;
        check(
            gnunet_unix_communicator::Datagram::decode(&packet[..len], f.runtime.mtu)?.message
                == message,
        )?;

        check(f.runtime.send_results(&mut |_| {})?)?;
        poll_fn(|cx| f.runtime.poll_write(cx, &mut |_| {})).await?;
        check(f.runtime.outputs.front().is_some_and(|out| {
            matches!(out.role, Role::SendResult(key) if key.id == live_id) && out.bytes == SLICE
        }))?;
        let idle = f.runtime.queues.values_mut().find(|q| q.id == idle_id);
        idle.ok_or("missing idle queue")?.idle.until = now;
        check(f.runtime.expire(Some(now), &mut |_| {})?)?;
        let replacement = f.dir.0.join("replacement");
        f.command(&create(&replacement)?).await?;
        flush(&mut f.runtime, &mut f.trace).await?;

        ack(&read_frame(&mut f.service).await?, live_id, NEW_MID, 1)?;
        check(matches!(
            Request::decode(&read_frame(&mut f.service).await?)?,
            Request::QueueUpdate(q) if q.id == live_id && q.length == 1
        ))?;
        check(matches!(
            Request::decode(&read_frame(&mut f.service).await?)?,
            Request::QueueDown(id, PEER) if id == idle_id
        ))?;
        let fresh = queue_id(&read_frame(&mut f.service).await?)?;
        check(fresh > live_id)?;
        check(matches!(
            Request::decode(&read_frame(&mut f.service).await?)?,
            Request::Created(_, true)
        ))?;
        check(f.runtime.statistics().queues == 2)
    })
}

#[test]
fn matching_callback_reopens_native_admission_during_another_partial_write() -> Result<(), Failure>
{
    run(async {
        let instance = Instance::new();
        let mut pils_instance = gnunet_pils::client::Instance::new();
        let mut f = Fixture::connect(&instance, &mut pils_instance).await?;
        let remote = f.dir.0.join("remote");
        let peer = UnixDatagram::bind(&remote)?;
        let messages = [[0, 5, 0, 0, 1], [0, 5, 0, 0, 2], [0, 5, 0, 0, 3]];
        let packet = |message: &[u8]| -> Result<Vec<u8>, Failure> {
            let mtu = f.runtime.mtu();
            let mut bytes = vec![0; gnunet_unix_communicator::encoded_len(message, mtu)?];
            gnunet_unix_communicator::encode(PEER, message, mtu, &mut bytes)?;
            Ok(bytes)
        };
        let mut packets = [
            packet(&messages[0])?,
            packet(&messages[1])?,
            packet(&messages[2])?,
        ];
        packets[0].extend_from_slice(b"ignored trailing bytes");

        peer.send_to(&packets[0], &f.native).await?;
        f.read_datagram().await?;
        peer.send_to(&packets[1], &f.native).await?;
        let now = f.runtime.clock.sample()?.now.as_micros();
        check(
            !f.runtime.incoming(now, &mut |_| {})?
                && f.runtime
                    .poll_network(
                        &mut Context::from_waker(std::task::Waker::noop()),
                        now,
                        &mut |_| {},
                    )
                    .is_pending(),
        )?;
        flush(&mut f.runtime, &mut f.trace).await?;
        check(matches!(
            Request::decode(&read_frame(&mut f.service).await?)?,
            Request::QueueSetup(queue, _) if queue.peer == PEER && queue.status == 1
        ))?;
        check(f.runtime.incoming(now, &mut |_| {})?)?;
        flush(&mut f.runtime, &mut f.trace).await?;
        let first = f.read_flow(&messages[0]).await?;
        f.read_datagram().await?;
        poll_fn(|cx| f.runtime.poll_write(cx, &mut |_| {})).await?;
        peer.send_to(&packets[2], &f.native).await?;
        let now = f.runtime.clock.sample()?.now.as_micros();
        check(
            f.runtime
                .poll_network(
                    &mut Context::from_waker(std::task::Waker::noop()),
                    now,
                    &mut |_| {},
                )
                .is_pending()
                && f.runtime.statistics().incoming_written == 1,
        )?;

        f.receive_flow(first).await?;
        f.read_datagram().await?;
        flush(&mut f.runtime, &mut f.trace).await?;
        let second = f.read_flow(&messages[1]).await?;
        let third = f.read_flow(&messages[2]).await?;
        check(first != second && first != third && second != third)?;
        f.receive_flow(second).await?;
        f.receive_flow(third).await?;
        let stats = f.runtime.statistics();
        check(stats.incoming_written == 3 && stats.incoming_callbacks == 3)
    })
}
