use super::{
    AbsoluteTime, AsyncWriteExt, BoundListeners, Context, Control, ControlledStore, Directory,
    Duration, Future, Index, IndexLimits, Limits, Listener, LocalListenerAccess, LocationSigner,
    NoPeers, Poll, Ports, ProtocolError, Rc, RefCell, Request, Server, ServiceOptions, Stream,
    SystemClock, TestResult, UnixAccess, WAIT, Waker, frame, pin, poll_fn, ports, pure, runtime,
    step, timeout,
};
use gnunet_fs::Content;
use std::sync::Arc;

#[derive(Default)]
struct Signing {
    started: Vec<u64>,
    fail: bool,
    waiter: Option<Waker>,
}

#[derive(Clone, Default)]
struct Signer(Rc<RefCell<Signing>>);

impl Signer {
    fn fail(&self) {
        let wake = {
            let mut signing = self.0.borrow_mut();
            signing.fail = true;
            signing.waiter.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

impl LocationSigner for Signer {
    fn start(&mut self, content: Content, _: AbsoluteTime) -> Result<(), ports::Error> {
        self.0.borrow_mut().started.push(content.size);
        Ok(())
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<ports::SignProgress, ports::Error>> {
        let mut signing = self.0.borrow_mut();
        if std::mem::take(&mut signing.fail) {
            return Poll::Ready(Err(ProtocolError::NotReady.into()));
        }
        signing.waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn close(&mut self) {}
}

fn sign_request(file_length: u64) -> Result<Vec<u8>, ProtocolError> {
    frame(Request::LocSign {
        expiration: AbsoluteTime::from_micros(1_000_000),
        key: [1; 64],
        query: [2; 64],
        file_length,
    })
}

type Native<'id, 'slots> = Server<'id, 'slots, 'static, ControlledStore, Signer, NoPeers>;

async fn park(
    server: &mut Native<'_, '_>,
    listeners: &[Listener<'_>],
    socket: &mut Stream,
    file_length: u64,
) -> TestResult {
    let request = sign_request(file_length)?;
    socket.write_all(&request).await?;
    // Each step reads one byte. Parsing the complete frame parks it without
    // consuming more input or waiting for a timer.
    for _ in request {
        step(server, listeners).await?;
    }
    poll_fn(|cx| {
        let mut drive = pin!(server.drive(listeners, None, |_| {}));
        assert!(drive.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    Ok(())
}

#[test]
fn pending_signer_resumes_buffered_clients_across_socket_slot_reuse() -> TestResult {
    let directory = Directory::new()?;
    let config = directory.config()?;
    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"fs", LocalListenerAccess::Owner).await?;
        let listeners = bound.listeners();
        let mut instance = pure::Instance::new();
        let mut clients = [pure::ClientSlot::default(); 2];
        let protocol = pure::Service::new(
            &mut instance,
            &mut clients,
            &mut [],
            pure::Limits::default(),
        )?;
        let signer = Signer::default();
        let mut server = Server::new(
            protocol,
            Ports {
                datastore: ControlledStore(Control::default()),
                signer: signer.clone(),
                peers: NoPeers,
                index: Index::open(directory.index(), IndexLimits::default())?,
                clock: Arc::new(SystemClock),
            },
            Limits {
                clients: 2,
                io_slice_bytes: 1,
                rescan_interval: Duration::from_secs(3600),
                ..Limits::default()
            },
            ServiceOptions::default(),
            UnixAccess::default(),
        )?;
        let mut original = Stream::connect(directory.socket()).await?;
        step(&mut server, &listeners).await?;
        let mut older = Stream::connect(directory.socket()).await?;
        step(&mut server, &listeners).await?;
        original.write_all(&sign_request(1)?).await?;
        while signer.0.borrow().started.is_empty() {
            step(&mut server, &listeners).await?;
        }
        park(&mut server, &listeners, &mut older, 2).await?;

        drop(original);
        while server.report().closed == 0 {
            step(&mut server, &listeners).await?;
        }
        let mut replacement = Stream::connect(directory.socket()).await?;
        step(&mut server, &listeners).await?;
        park(&mut server, &listeners, &mut replacement, 3).await?;
        assert_eq!(signer.0.borrow().started, [1]);

        for expected in [2, 3] {
            signer.fail();
            while signer.0.borrow().started.len() < expected {
                step(&mut server, &listeners).await?;
            }
            assert_eq!(signer.0.borrow().started[expected - 1], expected as u64);
        }
        assert_eq!(server.report().accepted, 3);
        assert_eq!(server.report().closed, 2);
        signer.fail();
        let report = timeout(WAIT, server.shutdown(|_| {})).await?;
        assert!(report.worker_quiesced);
        assert!(report.failure.is_none());
        Ok(())
    })
}
