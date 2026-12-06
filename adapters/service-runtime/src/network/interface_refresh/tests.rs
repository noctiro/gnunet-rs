use super::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};

const INTERVAL: Duration = Duration::from_secs(30);

fn unexpected_launch(_: interfaces::Limits) -> io::Result<Capture> {
    Err(io::Error::other("unexpected second interface capture"))
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn hints_coalesce_before_the_original_capture_finishes() -> io::Result<()> {
    let start = Instant::now();
    let mut refresh = InterfaceRefresh::new(interfaces::Limits::default(), start, INTERVAL)?;
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(Arc::clone(&flag));
    let mut cx = Context::from_waker(&waker);
    let (first, reply) = oneshot::channel();

    assert!(
        refresh
            .poll_with(&mut cx, start, |_| Ok(reply))
            .is_pending()
    );
    refresh.request_refresh();
    refresh.request_refresh();
    assert_eq!(refresh.next(), None);
    assert!(
        refresh
            .poll_with(&mut cx, start, unexpected_launch)
            .is_pending()
    );

    assert!(first.send(Ok(Vec::new())).is_ok());
    assert!(flag.0.load(Ordering::Relaxed));
    assert!(matches!(
        refresh.poll_with(&mut cx, start, unexpected_launch),
        Poll::Ready(Ok(InterfaceRefreshResult::Superseded))
    ));
    assert_eq!(refresh.next(), Some(start));

    let (replacement, reply) = oneshot::channel();
    assert!(replacement.send(Ok(Vec::new())).is_ok());
    assert!(matches!(
        refresh.poll_with(&mut cx, start, |_| Ok(reply)),
        Poll::Ready(Ok(InterfaceRefreshResult::Captured { started_at, rows }))
            if started_at == start && rows.is_empty()
    ));
    assert_eq!(refresh.next(), Some(start + INTERVAL));
    assert!(
        refresh
            .poll_with(&mut cx, start, unexpected_launch)
            .is_pending()
    );
    Ok(())
}

#[test]
fn a_superseded_capture_cannot_report_an_old_failure() -> io::Result<()> {
    let start = Instant::now();
    let mut refresh = InterfaceRefresh::new(interfaces::Limits::default(), start, INTERVAL)?;
    let mut cx = Context::from_waker(Waker::noop());
    let (capture, reply) = oneshot::channel();
    assert!(
        refresh
            .poll_with(&mut cx, start, |_| Ok(reply))
            .is_pending()
    );

    refresh.request_refresh();
    assert!(
        capture
            .send(Err(io::ErrorKind::PermissionDenied.into()))
            .is_ok()
    );
    assert!(matches!(
        refresh.poll_with(&mut cx, start, unexpected_launch),
        Poll::Ready(Ok(InterfaceRefreshResult::Superseded))
    ));
    assert_eq!(refresh.next(), Some(start));
    Ok(())
}

#[test]
fn launch_and_capture_failures_leave_a_future_retry() -> io::Result<()> {
    let start = Instant::now();
    let mut refresh = InterfaceRefresh::new(interfaces::Limits::default(), start, INTERVAL)?;
    let mut cx = Context::from_waker(Waker::noop());
    let failure = refresh.poll_with(&mut cx, start, |_| Err(io::ErrorKind::WouldBlock.into()));
    assert!(
        matches!(failure, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock)
    );

    let retry = start + INTERVAL;
    assert_eq!(refresh.next(), Some(retry));
    assert!(
        refresh
            .poll_with(&mut cx, start, unexpected_launch)
            .is_pending()
    );
    let (capture, reply) = oneshot::channel();
    assert!(
        capture
            .send(Err(io::ErrorKind::PermissionDenied.into()))
            .is_ok()
    );
    let failure = refresh.poll_with(&mut cx, retry, |_| Ok(reply));
    assert!(
        matches!(failure, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(refresh.next(), Some(retry + INTERVAL));
    Ok(())
}

#[test]
fn closing_releases_the_result_without_waiting_for_the_worker() -> io::Result<()> {
    let start = Instant::now();
    let mut refresh = InterfaceRefresh::new(interfaces::Limits::default(), start, INTERVAL)?;
    let mut cx = Context::from_waker(Waker::noop());
    let (capture, reply) = oneshot::channel();
    assert!(
        refresh
            .poll_with(&mut cx, start, |_| Ok(reply))
            .is_pending()
    );
    assert!(!capture.is_closed());

    refresh.close();
    refresh.request_refresh();
    assert!(capture.is_closed());
    assert_eq!(refresh.next(), None);
    assert!(
        refresh
            .poll_with(&mut cx, start, unexpected_launch)
            .is_pending()
    );
    Ok(())
}
