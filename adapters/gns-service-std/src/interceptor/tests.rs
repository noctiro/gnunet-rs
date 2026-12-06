use super::*;
use crate::{Close, Operation, Shared, Value};
use gnunet_gns::EffectKind;
use gnunet_gnsrecord::ZoneKeyType;
use gnunet_service_runtime::{clock::SystemClock, local};
use std::{collections::VecDeque, fs, future::poll_fn, path::PathBuf};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};

type TestResult<T> = Result<T, Box<dyn StdError>>;

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

struct Gate {
    value: oneshot::Receiver<()>,
    retirement: Option<oneshot::Receiver<()>>,
}

impl Operation for Gate {
    type Error = Fault;
    type Report = ();

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Fault> {
        None
    }

    fn poll(&mut self, cx: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Fault>> {
        Pin::new(&mut self.value).poll(cx).map(|result| {
            result
                .map(|()| Value::Revocation(true))
                .map_err(|_| Fault::Cancelled)
        })
    }

    fn begin_close(&mut self) -> Option<Fault> {
        self.value.close();
        None
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Close<(), Fault>> {
        match &mut self.retirement {
            Some(retirement) => Pin::new(retirement).poll(cx).map(|result| match result {
                Ok(()) => Close::Closed(()),
                Err(_) => Close::Failed(Fault::Closed),
            }),
            None => Poll::Ready(Close::Closed(())),
        }
    }
}

struct ProviderQueue(VecDeque<Gate>);

impl crate::Provider for ProviderQueue {
    type Operation = Gate;

    fn start(&mut self, effect: &EffectKind, _: Bounds) -> Result<Gate, Fault> {
        if !matches!(effect, EffectKind::Revocation { .. }) {
            return Err(Fault::InvalidInput);
        }
        self.0.pop_front().ok_or(Fault::Capacity)
    }

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Fault> {
        None
    }

    fn poll_shared(&mut self, _: &mut Context<'_>) -> Poll<Shared<Fault>> {
        Poll::Pending
    }

    fn begin_close(&mut self) -> Option<Fault> {
        None
    }

    fn is_closed(&self) -> bool {
        true
    }
}

impl crate::RefreshProvider for ProviderQueue {
    type RefreshOperation = Gate;

    fn start_refresh(&mut self, _: crate::RefreshEffect<'_>, _: Bounds) -> Result<Gate, Fault> {
        Err(Fault::Unavailable)
    }
}

async fn connect(
    interceptor: &mut Interceptor<'_, '_>,
    listener: &local::Listener,
) -> TestResult<local::Stream> {
    while !matches!(
        interceptor.client.drive(None).await?,
        SourceProgress::InitWritten(_)
    ) {}
    let (mut source, _) = listener.accept().await?;
    let mut frame = [0; 8];
    source.read_exact(&mut frame).await?;
    if !matches!(
        dns::ipc::Request::decode(&frame)?,
        dns::ipc::Request::Init {
            flags: dns::ipc::PRE_RESOLUTION
        }
    ) {
        return Err(Fault::Conflict.into());
    }
    Ok(source)
}

async fn receive<'d>(
    interceptor: &mut Interceptor<'d, '_>,
    source: &mut local::Stream,
    id: [u8; 8],
    packet: &[u8],
) -> TestResult<dns::Request<'d>> {
    let request = dns::ipc::Response { id, dns: packet };
    let mut bytes = [0; 128];
    let len = request.encode(&mut bytes)?;
    source.write_all(&bytes[..len]).await?;
    loop {
        if let SourceProgress::Request(note) = interceptor.client.drive(None).await? {
            let Event::Received(token) = interceptor.receive(note)? else {
                return Err(Fault::Conflict.into());
            };
            return Ok(token);
        }
    }
}

async fn written<'d>(interceptor: &mut Interceptor<'d, '_>) -> TestResult<dns::Request<'d>> {
    loop {
        if let SourceProgress::Written(token) = interceptor.client.drive(None).await? {
            return Ok(token);
        }
    }
}

const ROUTED: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x01h\x01g\0\0\x01\0\x01";

async fn exercise_callbacks() -> TestResult<()> {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce)?;
    let path = std::env::temp_dir().join(format!("gns-dns-{:016x}", u64::from_ne_bytes(nonce)));
    fs::create_dir(&path)?;
    let directory = Directory(path);
    let path = directory.0.join("mq");
    let listener = local::Listener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut config = Configuration::new(Default::default());
    let mut ztld = [0; 64];
    let zone = ZoneKey::new(ZoneKeyType::Edkey, [7; 32]).write_ztld(&mut ztld)?;
    config.set_value(b"gns", b".g", Some(zone.as_bytes()))?;
    let ownership = dns::Instance::new();
    let mut interceptor = Interceptor::new(
        &ownership,
        dns::EndpointSource::unix_with_clock(path, clock.clone()),
        &clock,
        config,
        Limits {
            source_bytes: 16 + ROUTED.len(),
            ..Limits::default()
        },
    )?;
    let mut source = connect(&mut interceptor, &listener).await?;

    let mut instance = gnunet_gns::Instance::new();
    let (revoke, first) = oneshot::channel();
    let (_parked, second) = oneshot::channel();
    let (retire, late) = oneshot::channel();
    let mut manager = Manager::new(
        &mut instance,
        ProviderQueue(
            [
                Gate {
                    value: first,
                    retirement: None,
                },
                Gate {
                    value: second,
                    retirement: Some(late),
                },
            ]
            .into(),
        ),
        gnunet_gns::Limits {
            queries: 1,
            ..Default::default()
        },
    )?;
    let forward = receive(&mut interceptor, &mut source, [1; 8], &[]).await?;
    let answer = receive(&mut interceptor, &mut source, [2; 8], ROUTED).await?;
    let waiting = receive(&mut interceptor, &mut source, [3; 8], ROUTED).await?;
    let now = clock.sample()?.now;

    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Lookup(token)) if token == answer)
    );
    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Admitted { request, action: Action::Forward }) if request == forward)
    );
    revoke.send(()).map_err(|()| Fault::Closed)?;
    let ready = loop {
        let event = poll_fn(|cx| manager.poll(cx, now)).await?;
        interceptor.manager_event(&event);
        if matches!(event, manager::Event::Ready { .. }) {
            break event;
        }
    };
    // The answer is blocked by the queued Forward, but the original GNS slot
    // is free and the queued lookup must start without another source event.
    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Lookup(token)) if token == waiting)
    );
    interceptor.manager_event(&ready);
    assert!(interceptor.work(&mut manager, Some(now))?.is_none());

    let done = written(&mut interceptor).await?;
    assert_eq!(done, forward);
    interceptor.source(SourceProgress::Written(done), &mut manager);
    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Retired(token)) if token == forward)
    );
    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Admitted { request, action: Action::Answer { rcode: 3, .. } }) if request == answer)
    );
    let done = written(&mut interceptor).await?;
    assert_eq!(done, answer);
    interceptor.source(SourceProgress::Written(done), &mut manager);
    assert!(
        matches!(interceptor.work(&mut manager, Some(now))?, Some(Event::Retired(token)) if token == answer)
    );
    let mut forwarded = [0; 16];
    source.read_exact(&mut forwarded).await?;
    assert!(
        matches!(dns::ipc::Request::decode(&forwarded)?, dns::ipc::Request::Reply { id, decision: dns::ipc::Decision::Forward } if id == [1; 8])
    );
    let mut response = [0; 16 + ROUTED.len()];
    source.read_exact(&mut response).await?;
    assert!(
        matches!(dns::ipc::Request::decode(&response)?, dns::ipc::Request::Reply { id, decision: dns::ipc::Decision::Answer(bytes) } if id == [2; 8] && bytes[3] & 0x0f == 3)
    );

    loop {
        let event = poll_fn(|cx| manager.poll(cx, now)).await?;
        if matches!(event, manager::Event::Started { .. }) {
            break;
        }
    }
    drop(source);
    let lost = interceptor.client.drive(None).await?;
    assert!(matches!(lost, SourceProgress::Lost { requests: 1, .. }));
    interceptor.source(lost, &mut manager);
    assert!(interceptor.work(&mut manager, None)?.is_none());
    let mut replacement = connect(&mut interceptor, &listener).await?;
    let fresh = receive(&mut interceptor, &mut replacement, [3; 8], &[]).await?;
    assert_ne!(fresh, waiting);
    assert_eq!(manager.queries(), 1);

    interceptor.begin_close(&mut manager, true);
    manager.begin_close()?;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        interceptor.poll_native_guard(&mut cx, &mut manager),
        Some(Event::Source(SourceProgress::Lost { .. }))
    ));
    assert!(
        matches!(interceptor.work(&mut manager, None)?, Some(Event::Retired(token)) if token == fresh)
    );
    retire.send(()).map_err(|()| Fault::Closed)?;
    let retired = poll_fn(|cx| manager.poll_close(cx)).await?;
    assert!(matches!(retired, manager::Event::Retired { .. }));
    interceptor.manager_event(&retired);
    assert!(
        matches!(interceptor.work(&mut manager, None)?, Some(Event::Retired(token)) if token == waiting)
    );
    assert!(interceptor.is_stopped());
    assert_eq!(manager.queries(), 0);
    Ok(())
}

#[test]
fn source_credit_and_clock_free_retirement_follow_the_original_callbacks() -> TestResult<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), exercise_callbacks()).await?
    })
}
