use super::{SessionId, SessionReport, Sessions, Stop};
use crate::Error;
use std::{
    cell::Cell,
    future::{Future, poll_fn},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::{
    sync::{Notify, oneshot},
    time::Instant,
};

#[derive(Default)]
struct Notifier(Notify);

impl Wake for Notifier {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

fn dormant(stop: Stop, polls: Rc<Cell<usize>>) -> impl Future<Output = SessionReport> {
    poll_fn(move |_| {
        polls.set(polls.get() + 1);
        if stop.requested() {
            Poll::Ready(SessionReport {
                error: Some(Error::Stopped),
                ..SessionReport::default()
            })
        } else {
            Poll::Pending
        }
    })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check per-session wake and expiry outcomes"
)]
fn a_ready_session_does_not_poll_its_parked_neighbour() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut sessions = Sessions::new(2)?;
            let grace = Duration::from_secs(1);
            let hard = Instant::now() + Duration::from_secs(30);
            let first_stop = Stop::new();
            let first_polls = Rc::new(Cell::new(0));
            sessions
                .reserve()?
                .insert(SessionId(1), hard, first_stop.clone(), || {
                    dormant(first_stop.clone(), first_polls.clone())
                })?;
            let (send, receive) = oneshot::channel();
            sessions
                .reserve()?
                .insert(SessionId(2), hard, Stop::new(), || async move {
                    SessionReport {
                        socks_granted: receive.await.is_ok(),
                        ..SessionReport::default()
                    }
                })?;
            let notified = Arc::new(Notifier::default());
            let wake = Waker::from(notified.clone());
            let mut cx = Context::from_waker(&wake);
            assert!(sessions.poll_next(&cx).is_none());
            send.send(())
                .map_err(|()| "session closed before its input")?;
            tokio::time::timeout(grace, notified.0.notified()).await?;
            assert!(
                sessions
                    .poll_next(&cx)
                    .is_some_and(|report| report.socks_granted)
            );
            assert_eq!(first_polls.get(), 1);

            let expired = Stop::new();
            sessions
                .reserve()?
                .insert(SessionId(3), Instant::now(), expired.clone(), || {
                    dormant(expired.clone(), Rc::new(Cell::new(0)))
                })?;
            assert_eq!(sessions.poll_guard(&mut cx, grace), Some(SessionId(3)));
            assert!(expired.cleanup_hard().is_some());
            assert!(!first_stop.requested());
            assert!(matches!(
                sessions.poll_next(&cx).and_then(|report| report.error),
                Some(Error::Stopped)
            ));
            let cleanup = Instant::now() + grace;
            sessions.stop_all(cleanup);
            assert_eq!(first_stop.cleanup_hard(), Some(cleanup));
            assert!(matches!(
                sessions.poll_next(&cx).and_then(|report| report.error),
                Some(Error::Stopped)
            ));
            assert!(sessions.is_empty());
            Ok(())
        })
}
