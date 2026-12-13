//! Native DHT owner regressions.
use super::*;
use gnunet_client_host::resolution::{AddressLookup, ResolutionContext, ResolutionTimer};
use gnunet_service_runtime::clock::RuntimeClock;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[cfg(unix)]
mod receive;

type Failure = Box<dyn std::error::Error + Send + Sync>;

#[derive(Default)]
struct Ports {
    created: AtomicUsize,
    dropped: Arc<AtomicUsize>,
    elapsed: Arc<AtomicBool>,
    delay_ms: AtomicUsize,
}
struct Timer {
    dropped: Arc<AtomicUsize>,
    elapsed: Arc<AtomicBool>,
}
impl Future for Timer {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        if self.elapsed.swap(false, Ordering::SeqCst) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}
impl ResolutionContext for Ports {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        Arc::new(clock::SystemClock)
    }

    fn lookup(&self, _: &[u8], _: Duration) -> io::Result<Option<Box<dyn AddressLookup>>> {
        Err(io::Error::other(
            "retry ownership does not resolve addresses",
        ))
    }

    fn timer(&self, delay: Duration) -> io::Result<ResolutionTimer> {
        self.delay_ms.store(
            usize::try_from(delay.as_millis()).map_err(io::Error::other)?,
            Ordering::SeqCst,
        );
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(Box::pin(Timer {
            dropped: Arc::clone(&self.dropped),
            elapsed: Arc::clone(&self.elapsed),
        }))
    }
}

fn client<'a>(instance: &'a mut Instance, ports: Arc<Ports>) -> Result<Client<'a>, Error> {
    Client::new(
        instance,
        EndpointSource::configuration(gnunet_config::Configuration::default(), b"dht", ports),
        Limits::default(),
    )
}

#[test]
fn requested_epochs_do_not_schedule_transport_failures() -> Result<(), Failure> {
    let ports = Arc::new(Ports::default());
    let mut instance = Instance::new();
    let mut client = client(&mut instance, Arc::clone(&ports))?;
    let key = [13; 64];
    for _ in 0..32 {
        let get = client.get(Get {
            key: &key,
            block_type: 10,
            options: 1,
            replication: 1,
            extended_query: &[],
        })?;
        // Mint the actual pure owner's epoch. This test makes no claim that
        // a physical native connection was opened or successfully attached.
        let epoch = client.core.connect()?;
        assert_eq!(client.stop(get)?, Cancel::BeforeIssue);
        assert!(matches!(
            client.reconnect()?,
            Progress::Lost {
                epoch: original,
                cause: LossCause::Requested,
                retained,
            } if original == epoch && retained.gets == 0
        ));
        assert!(client.retire_io()?.is_none());
    }
    assert_eq!(ports.created.load(Ordering::SeqCst), 0);
    assert!(matches!(
        client.reconnect(),
        Err(Error::Protocol(ProtocolError::NotReady))
    ));
    client.core.connect()?;
    assert!(matches!(
        client.retire_failed(LossCause::Eof)?,
        Progress::Lost {
            cause: LossCause::Eof,
            ..
        }
    ));
    assert_eq!(ports.created.load(Ordering::SeqCst), 1);
    assert_eq!(ports.delay_ms.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn deliberate_rotation_preserves_the_original_pending_failure_timer() -> Result<(), Failure> {
    let ports = Arc::new(Ports::default());
    let mut instance = Instance::new();
    let mut client = client(&mut instance, Arc::clone(&ports))?;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..18 {
        ports.elapsed.store(true, Ordering::SeqCst);
        assert!(matches!(
            client.poll_with_input(&mut cx, None, true),
            Poll::Ready(Ok(Progress::Unavailable(_)))
        ));
    }
    ports.elapsed.store(false, Ordering::SeqCst);
    assert_eq!(ports.delay_ms.load(Ordering::SeqCst), 65_536);
    let created = ports.created.load(Ordering::SeqCst);
    let dropped = ports.dropped.load(Ordering::SeqCst);
    assert_eq!(created, 18);
    assert_eq!(dropped, created - 1);
    for _ in 0..32 {
        assert!(client.retire_io()?.is_none());
        assert!(client.poll_with_input(&mut cx, None, false).is_pending());
        assert_eq!(ports.created.load(Ordering::SeqCst), created);
        assert_eq!(ports.dropped.load(Ordering::SeqCst), dropped);
    }
    ports.elapsed.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.poll_with_input(&mut cx, None, true),
        Poll::Ready(Ok(Progress::Unavailable(_)))
    ));
    assert_eq!(ports.delay_ms.load(Ordering::SeqCst), 131_072);
    assert!(client.close().is_none());
    assert_eq!(ports.dropped.load(Ordering::SeqCst), created + 1);
    Ok(())
}
