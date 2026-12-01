#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert socket progress and wake ownership after fallible setup"
)]

use super::ready::ReadyClients;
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
    host.applications.ready().begin();
    host.poll_clients(&mut Context::from_waker(Waker::noop()))
}

fn init(options: u32) -> Request<'static> {
    Request::Init {
        options,
        types: MessageTypes::new(&[]),
    }
}

#[test]
fn ready_ids_are_ordered_once_per_turn_and_stale_wakes_are_ignored() -> Test {
    let ready = ReadyClients::default();
    let third = ready.register(3, 3)?;
    let first = ready.register(1, 3)?;
    let second = ready.register(2, 3)?;
    let stale_waker = first.waker();
    ready.begin();
    assert_eq!(
        [ready.next(), ready.next(), ready.next()],
        [Some(1), Some(2), Some(3)]
    );
    assert!(!ready.finish(Waker::noop()));

    third.schedule();
    first.schedule();
    first.schedule();
    ready.begin();
    assert_eq!(ready.next(), Some(1));
    first.schedule();
    second.schedule();
    assert_eq!(
        [ready.next(), ready.next(), ready.next()],
        [Some(2), Some(3), None]
    );
    assert!(ready.finish(Waker::noop()));

    drop(first);
    stale_waker.wake();
    ready.begin();
    assert_eq!(ready.next(), None);
    assert!(!ready.finish(Waker::noop()));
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
    assert_eq!(host.clients[&idle].polls, 1);
    assert_eq!(host.clients[&receiving].polls, 1);
    assert!(!turn(&mut host));
    assert_eq!(host.clients[&receiving].polls, 1);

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
    assert_eq!(host.clients[&idle].polls, 1);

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
    assert!(!host.clients.contains_key(&receiving));
    assert_eq!(host.report().closed, 1);
    assert_eq!(host.clients[&idle].polls, 1);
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
    assert_eq!(host.clients[&id].polls, 1);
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
                if host.clients[&id].link.frame().is_some() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await??;
        assert_eq!(host.clients[&id].link.frame(), Some(&wire[..used]));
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
        assert!(host.clients[&id].link.frame().is_none());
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
