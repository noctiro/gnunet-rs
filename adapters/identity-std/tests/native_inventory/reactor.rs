//! Native readiness, deadlines, and capacity wakeups over private local IPC.

use super::{Failure, Temporary, code, frame, listen, send};
use gnunet_identity::{Core, Ego, KeyType, Limits as InventoryLimits, SecretKey, SecretKeyView};
use gnunet_identity_host::{
    Error, backend, database,
    server::{Client, CloseCause, Event, Limits, Ports, Progress, Server},
    worker::Worker,
};
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    local::{Listener as LocalListener, Stream},
    service::{Listener, ServiceOptions, ShutdownMode},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::identity::{Request, Response};
use std::{
    future::Future,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Wake, Waker},
    time::Duration,
};
use tokio::time::Instant;

struct Fixture {
    listener: LocalListener,
    path: PathBuf,
    temporary: Temporary,
}

impl Fixture {
    fn new() -> Result<Self, Failure> {
        let temporary = Temporary::new()?;
        let path = temporary.0.join("ipc");
        let listener = listen(&path)?;
        Ok(Self {
            listener,
            path,
            temporary,
        })
    }

    fn recover(&self, limits: InventoryLimits) -> Result<(Core, u64, Worker), Failure> {
        let (core, store) = database::recover(
            self.temporary.0.join("store"),
            backend::Limits { body_bytes: 1024 },
            limits,
        )?
        .into_parts();
        let generation = store.generation();
        Ok((core, generation, Worker::start(store)?))
    }

    async fn connect(&self, server: &mut Server<'_>) -> Result<(Stream, Client), Failure> {
        let stream = Stream::connect(&self.path).await?;
        let mut original = None;
        while original.is_none() {
            if server
                .drive(&[Listener::Unix(&self.listener)], None, |event| {
                    if let Event::Accepted(client) = event {
                        original = Some(client);
                    }
                })
                .await?
                != Progress::Activity
            {
                return Err("expected an accepted source".into());
            }
        }
        Ok((stream, original.ok_or("missing accepted source")?))
    }
}

fn ports() -> Ports {
    Ports {
        options: ServiceOptions::default(),
        unix: UnixAccess {
            match_uid: cfg!(unix),
            match_gid: false,
        },
        clock: Arc::new(SystemClock),
    }
}

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), test).await? })
}

async fn drive_writes(server: &mut Server<'_>, expected: u64) -> Result<(), Failure> {
    while server.report().written < expected {
        if server.drive(&[], None, |_| {}).await? != Progress::Activity {
            return Err("server stopped before writing the response".into());
        }
    }
    Ok(())
}

async fn drive_to_quiet_boundary(server: &mut Server<'_>) -> Result<(), Failure> {
    let until = Instant::now() + Duration::from_millis(50);
    loop {
        match server.drive(&[], Some(until), |_| {}).await? {
            Progress::Activity => {}
            Progress::WaitDeadline => return Ok(()),
            Progress::Stopped => return Err("server stopped while awaiting readiness".into()),
        }
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert original close and slot identity"
)]
fn silent_source_expires_and_original_handle_cannot_close_replacement() -> Result<(), Failure> {
    run(async {
        let fixture = Fixture::new()?;
        let (core, generation, mut worker) = fixture.recover(InventoryLimits::default())?;
        let mut server = Server::new(
            core,
            &mut worker,
            generation,
            Limits {
                clients: 1,
                first_input: Duration::from_millis(50),
                ..Limits::default()
            },
            ports(),
        )?;
        let (_silent, original) = fixture.connect(&mut server).await?;
        let mut timed_out = false;
        assert_eq!(
            server.drive(&[], None, |event| {
                timed_out |= matches!(event, Event::Closed { client, cause: CloseCause::Deadline } if client == original);
            }).await?,
            Progress::Activity,
        );
        assert!(timed_out);

        let (_next, replacement) = fixture.connect(&mut server).await?;
        assert_ne!(original, replacement);
        assert!(matches!(
            server.close(&original, &mut |_| {}),
            Err(Error::Protocol(Fault::Stale))
        ));
        assert_eq!(server.report().closed, 1);
        server.close(&replacement, &mut |_| {})?;
        assert!(server.shutdown(|_| {}).await.failure.is_none());
        Ok(())
    })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert an idle monitor closes on soft shutdown"
)]
fn soft_shutdown_closes_idle_monitor_without_socket_readiness() -> Result<(), Failure> {
    run(async {
        let fixture = Fixture::new()?;
        let (core, generation, mut worker) = fixture.recover(InventoryLimits::default())?;
        let mut server = Server::new(core, &mut worker, generation, Limits::default(), ports())?;
        let (mut stream, monitor) = fixture.connect(&mut server).await?;
        send(&mut stream, Request::Start).await?;
        drive_writes(&mut server, 1).await?;
        assert!(matches!(
            Response::decode(&frame(&mut stream).await?)?,
            Response::EndOfList
        ));
        drive_to_quiet_boundary(&mut server).await?;

        server.request_shutdown(ShutdownMode::Soft);
        let mut retired = false;
        assert_eq!(
            server.drive(&[], None, |event| {
                retired |= matches!(event, Event::Closed { client, cause: CloseCause::Shutdown } if client == monitor);
            }).await?,
            Progress::Activity,
        );
        assert!(retired);
        assert_eq!(server.drive(&[], None, |_| {}).await?, Progress::Stopped);
        assert!(server.shutdown(|_| {}).await.failure.is_none());
        Ok(())
    })
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Relaxed);
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert the parked request and real release wake"
)]
fn releasing_a_caller_snapshot_wakes_the_original_parked_request() -> Result<(), Failure> {
    run(async {
        let mut bytes = [0x42; 36];
        bytes[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
        let sample = Core::new(
            InventoryLimits::default(),
            vec![Ego::new(b"alpha", SecretKey::new(bytes)?)?],
        )?;
        // Two one-ego revisions fit, while retaining the older empty revision
        // prevents the rename from allocating its after-image.
        let snapshot_bytes = 2 * sample.retained_snapshot_bytes();
        drop(sample);
        let fixture = Fixture::new()?;
        let (core, generation, mut worker) = fixture.recover(InventoryLimits {
            snapshot_bytes,
            ..InventoryLimits::default()
        })?;
        let historical = core.snapshot();
        let mut server = Server::new(core, &mut worker, generation, Limits::default(), ports())?;
        let (mut stream, _) = fixture.connect(&mut server).await?;
        send(
            &mut stream,
            Request::Create {
                name: b"alpha",
                key: SecretKeyView::new(&bytes)?,
            },
        )
        .await?;
        drive_writes(&mut server, 1).await?;
        code(&frame(&mut stream).await?, 0)?;
        send(
            &mut stream,
            Request::Rename {
                old: b"alpha",
                new: b"bravo",
            },
        )
        .await?;
        drive_to_quiet_boundary(&mut server).await?;
        assert_eq!(server.report().submitted, 1);

        let wake = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&wake));
        let mut cx = Context::from_waker(&waker);
        assert!(server.poll(&mut cx, &[], None, &mut |_| {}).is_pending());
        assert!(!wake.0.load(Relaxed));
        std::thread::spawn(move || drop(historical))
            .join()
            .map_err(|_| "snapshot release thread failed")?;
        assert!(wake.0.load(Relaxed));

        drive_writes(&mut server, 2).await?;
        code(&frame(&mut stream).await?, 0)?;
        let stopped = server.shutdown(|_| {}).await;
        assert_eq!(stopped.report.committed, 2);
        assert!(stopped.failure.is_none());
        Ok(())
    })
}
