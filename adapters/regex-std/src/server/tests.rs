use super::{ClientId, Core, Event, Limits, Ports, Server, StringBytes};
use gnunet_regex_service::Work;
use gnunet_service_runtime::{clock::SystemClock, service::Listener};
use gnunet_types::Error as Fault;
use gnunet_wire::official::regex::Request;
use std::{
    error::Error,
    future::poll_fn,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

async fn connect(
    server: &mut Server,
    listener: &TcpListener,
) -> Result<(TcpStream, Option<ClientId>), Box<dyn Error>> {
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let accepted = poll_fn(|cx| Listener::Tcp(listener).poll_canonical_connection(cx)).await?;
    let mut admitted = None;
    server.attach(accepted, &mut |event| {
        if let Event::Accepted(id) = event {
            admitted = Some(id);
        }
    })?;
    Ok((client, admitted))
}

#[test]
fn budgeted_poll_and_slot_reuse_respect_live_clients() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(check_live_clients())
}

async fn check_live_clients() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut server = Server::new(
        Core::new(Default::default())?,
        Limits {
            clients: 3,
            quantum: 1,
            ..Limits::default()
        },
        Ports {
            clock: Arc::new(SystemClock),
            options: Default::default(),
            unix: Default::default(),
        },
    )?;
    let (_first_socket, _first) = connect(&mut server, &listener).await?;
    let (_original_socket, original) = connect(&mut server, &listener).await?;
    let original = original.ok_or(Fault::NotReady)?;
    let (_third_socket, _third) = connect(&mut server, &listener).await?;
    assert_eq!(server.physical_clients(), 3);

    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    for wake_count in [1, 2, 2] {
        assert!(matches!(
            server.poll(&mut cx, &[], None, |_| {}),
            Poll::Pending
        ));
        assert_eq!(wakes.0.load(Ordering::Relaxed), wake_count);
    }
    assert!(matches!(
        server.poll(&mut cx, &[], None, |_| {}),
        Poll::Pending
    ));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 3);

    let resumed_wakes = Arc::new(Wakes::default());
    let resumed_waker = Waker::from(resumed_wakes.clone());
    let mut resumed = Context::from_waker(&resumed_waker);
    for wake_count in [1, 2, 2] {
        assert!(matches!(
            server.poll(&mut resumed, &[], None, |_| {}),
            Poll::Pending
        ));
        assert_eq!(resumed_wakes.0.load(Ordering::Relaxed), wake_count);
    }

    let original_slot = server.slot(&original)?;
    let now = server.sample_times()?;
    let core = server.core_mut();
    core.handle(
        &original,
        Request::Search {
            string: StringBytes::new(b"search")?,
        },
        now,
    )?;
    let Some(Work::Get { job: target, .. }) = core.next_work()? else {
        return Err(Fault::Conflict.into());
    };
    core.get_started(&target)?;

    server.close_client(&original, &mut |_| {})?;
    assert_eq!(server.physical_clients(), 2);
    assert!(!server.reap(&mut |_| {})?);
    let (_rejected_socket, rejected) = connect(&mut server, &listener).await?;
    assert!(rejected.is_none());
    assert_eq!(server.report().rejected, 1);

    let core = server.core_mut();
    let Some(Work::Retire {
        job,
        target: retiring,
        ..
    }) = core.next_work()?
    else {
        return Err(Fault::Conflict.into());
    };
    assert_eq!(retiring, target);
    core.retired(&job)?;
    assert!(server.reap(&mut |_| {})?);
    let (_replacement_socket, replacement) = connect(&mut server, &listener).await?;
    let replacement = replacement.ok_or(Fault::NotReady)?;
    assert_ne!(replacement, original);
    assert_eq!(server.slot(&replacement)?, original_slot);
    assert!(server.close_client(&original, &mut |_| {}).is_err());
    assert_eq!(server.physical_clients(), 3);
    server.close_all(|_| {})?;
    assert!(server.is_drained());
    Ok(())
}
