use super::ClientLink;
use crate::{
    Error, Host, Identity, Limits, ServiceOptions,
    test_support::pair,
    tests::{alongside, command, connected, endpoint, frame, request, send},
};
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE, MessageSequence,
    core::{
        ClassOrder, Direction, FULL_INBOUND, MessageTypes, PeerClass, PeerId, Request, Response,
        Traffic,
    },
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

const REMOTE: PeerId = PeerId([34; 32]);
const OTHER: PeerId = PeerId([51; 32]);
const MESSAGE: [u8; 8] = [0, 8, 0, 0, 1, 2, 3, 4];
type Test = Result<(), Box<dyn std::error::Error>>;

fn disconnected_host<'a>(
    identity: &'a Identity,
    limits: Limits,
) -> Result<Host<'a>, Box<dyn std::error::Error>> {
    let mut host = Host::new(
        identity,
        b"",
        PeerClass::UNKNOWN,
        endpoint()?,
        limits,
        ServiceOptions::default(),
    )?;
    host.connect_now = false;
    host.retry_at = u64::MAX;
    Ok(host)
}

fn turn(host: &mut Host<'_>) -> bool {
    host.poll_clients(&mut Context::from_waker(Waker::noop()))
}

fn link<'a>(host: &'a Host<'_>, id: u64) -> Option<&'a ClientLink> {
    host.clients
        .rows()
        .iter()
        .find_map(|(_, client)| (client.id == id).then_some(client))
}

fn init(options: u32) -> Request<'static> {
    Request::Init {
        options,
        types: MessageTypes::new(&[]),
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn application_retirement_holds_its_connection_slot_until_native_close() -> Test {
    use gnunet_service_runtime::connection::Connection;
    use tokio::net::UnixStream;

    let identity = Identity::from_seed([10; 32]);
    let mut host = disconnected_host(
        &identity,
        Limits {
            max_clients: 1,
            ..Limits::default()
        },
    )?;
    let (first, _first_socket) = UnixStream::pair()?;
    let first = host.attach_client(Connection::from_unix(first))?;
    assert!(!turn(&mut host));

    host.applications.remove(first);
    let (refused, _refused_socket) = UnixStream::pair()?;
    assert!(matches!(
        host.attach_client(Connection::from_unix(refused)),
        Err(crate::HostError::Protocol(Error::Capacity))
    ));

    assert!(turn(&mut host));
    assert!(link(&host, first).is_none());
    let (replacement, _replacement_socket) = UnixStream::pair()?;
    let replacement = host.attach_client(Connection::from_unix(replacement))?;
    assert!(replacement > first);
    assert!(!turn(&mut host));
    assert_eq!(link(&host, replacement).ok_or(Error::NotReady)?.polls, 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn output_and_retirement_schedule_only_the_recipient() -> Test {
    let identity = Identity::from_seed([11; 32]);
    let mut host = disconnected_host(&identity, Limits::default())?;
    let (idle, _idle_socket) = pair().await?;
    let (receiving, mut stream) = pair().await?;
    let idle = host.attach_client(idle)?;
    let receiving = host.attach_client(receiving)?;
    assert!(!turn(&mut host));
    assert_eq!(link(&host, idle).ok_or(Error::NotReady)?.polls, 1);
    assert_eq!(link(&host, receiving).ok_or(Error::NotReady)?.polls, 1);
    assert!(!turn(&mut host));
    assert_eq!(link(&host, receiving).ok_or(Error::NotReady)?.polls, 1);

    command(&mut host.applications, receiving, init(FULL_INBOUND))?;
    let reply = alongside(&mut host, async { Ok(frame(&mut stream).await?) }).await?;
    assert!(matches!(
        Response::decode(&reply, ClassOrder::Little)?,
        Response::InitReply { .. }
    ));
    host.applications.traffic(
        Direction::Inbound,
        REMOTE,
        MessageSequence::decode(&MESSAGE)?,
    );
    let traffic = alongside(&mut host, async { Ok(frame(&mut stream).await?) }).await?;
    assert!(matches!(Response::decode(&traffic, ClassOrder::Little)?,
        Response::Traffic { peer: REMOTE, traffic: Traffic::Full(body), .. } if body == MESSAGE));
    assert!(!turn(&mut host));
    assert_eq!(link(&host, idle).ok_or(Error::NotReady)?.polls, 1);

    // The full notification cannot fit in a wire frame, so there is only a
    // retirement to deliver. The recipient has no pending socket I/O.
    let mut oversized = vec![0; MAX_MESSAGE_SIZE];
    oversized[..2].copy_from_slice(&u16::MAX.to_be_bytes());
    host.applications.traffic(
        Direction::Inbound,
        REMOTE,
        MessageSequence::decode(&oversized)?,
    );
    assert!(turn(&mut host));
    assert!(link(&host, receiving).is_none());
    assert_eq!(host.report().closed, 1);
    assert_eq!(link(&host, idle).ok_or(Error::NotReady)?.polls, 1);
    Ok(())
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_read_wakes_the_repolled_drive_without_revisiting_the_idle_link() -> Test {
    let identity = Identity::from_seed([12; 32]);
    let mut host = disconnected_host(&identity, Limits::default())?;
    let (connection, mut stream) = pair().await?;
    let id = host.attach_client(connection)?;
    let old = Arc::new(Wakes::default());
    let old_waker = Waker::from(Arc::clone(&old));
    {
        let mut drive = pin!(host.drive(&[], |_| {}));
        assert!(
            drive
                .as_mut()
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
    }
    let current = Arc::new(Wakes::default());
    let current_waker = Waker::from(Arc::clone(&current));
    {
        let mut drive = pin!(host.drive(&[], |_| {}));
        assert!(
            drive
                .as_mut()
                .poll(&mut Context::from_waker(&current_waker))
                .is_pending()
        );
        assert_eq!(current.0.load(Ordering::Relaxed), 0);
        let mut wire = [0; 16];
        let used = init(0).encode(&mut wire)?;
        stream.write_all(&wire[..used]).await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while current.0.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
    }
    assert_eq!(link(&host, id).ok_or(Error::NotReady)?.polls, 1);
    let reply = alongside(&mut host, async { Ok(frame(&mut stream).await?) }).await?;
    assert!(matches!(
        Response::decode(&reply, ClassOrder::Little)?,
        Response::InitReply { .. }
    ));
    assert_eq!(host.report().requests, 1);
    Ok(())
}

#[derive(Clone, Copy)]
enum Release {
    Take,
    Discard,
    Disconnect,
}

#[tokio::test(flavor = "current_thread")]
async fn retained_send_resumes_after_capacity_or_peer_changes_without_more_input() -> Test {
    let identity = Identity::from_seed([13; 32]);
    for release in [Release::Take, Release::Discard, Release::Disconnect] {
        let mut host = disconnected_host(
            &identity,
            Limits {
                max_pending_frames: 1,
                ..Limits::default()
            },
        )?;
        let (connection, mut stream) = pair().await?;
        let id = host.attach_client(connection)?;
        let a = &mut host.applications;
        command(a, id, init(0))?;
        drop(a.take_output(id).ok_or(Error::NotReady)?);
        for peer in [OTHER, REMOTE] {
            connected(a, peer);
            drop(a.take_output(id).ok_or(Error::NotReady)?);
        }
        request(a, id, OTHER, MESSAGE.len().try_into()?, 1)?;
        drop(a.take_output(id).ok_or(Error::NotReady)?);
        send(a, id, OTHER, &MESSAGE)?;
        let queued = a.find_submission(|_| true).ok_or(Error::NotReady)?;
        request(a, id, REMOTE, MESSAGE.len().try_into()?, 2)?;
        drop(a.take_output(id).ok_or(Error::NotReady)?);

        let mut wire = [0; 128];
        let used = Request::Send {
            peer: REMOTE,
            priority: 1,
            deadline: 0,
            messages: &MESSAGE,
        }
        .encode(&mut wire)?;
        stream.write_all(&wire[..used]).await?;
        tokio::time::timeout(
            Duration::from_secs(3),
            poll_fn(|cx| {
                if let Poll::Ready(result) = host.poll(cx, &[], &mut |_| {}) {
                    return Poll::Ready(result);
                }
                if link(&host, id).is_some_and(|client| client.link.frame().is_some()) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await??;
        assert_eq!(
            link(&host, id).and_then(|client| client.link.frame()),
            Some(&wire[..used])
        );
        assert!(!turn(&mut host));
        assert_eq!(host.report().requests, 0);
        match release {
            Release::Take => drop(
                host.applications
                    .take_submission(queued)
                    .ok_or(Error::NotReady)?,
            ),
            Release::Discard => host.applications.remove_peer(OTHER),
            Release::Disconnect => host.applications.remove_peer(REMOTE),
        }
        assert!(turn(&mut host));
        assert!(
            link(&host, id)
                .ok_or(Error::NotReady)?
                .link
                .frame()
                .is_none()
        );
        assert_eq!(host.report().requests, 1);
        let next = host
            .applications
            .find_submission(|_| true)
            .ok_or(Error::NotReady)?;
        assert_eq!(
            next.peer,
            if matches!(release, Release::Disconnect) {
                OTHER
            } else {
                REMOTE
            }
        );
        assert_eq!(
            host.applications
                .submission(next)
                .ok_or(Error::NotReady)?
                .messages
                .bytes(),
            MESSAGE
        );
    }
    Ok(())
}
