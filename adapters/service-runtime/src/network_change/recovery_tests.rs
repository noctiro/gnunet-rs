//! Deterministic route subscription recovery and retirement checks.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Recovery tests assert the native owner's visible events and retirement calls."
)]

use super::*;
use std::{cell::Cell, rc::Rc, task::Waker};
use tokio::time::advance;

#[derive(Default)]
struct Native {
    change: Cell<Option<io::Result<()>>>,
    close_error: Cell<Option<io::ErrorKind>>,
    close_calls: Cell<usize>,
}

struct Source(Rc<Native>);

impl Subscription for Source {
    fn poll_changed(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.change.take().map_or(Poll::Pending, Poll::Ready)
    }

    fn close(&mut self) -> io::Result<()> {
        self.0.close_calls.set(self.0.close_calls.get() + 1);
        match self.0.close_error.get() {
            Some(kind) => Err(kind.into()),
            None => Ok(()),
        }
    }
}

fn retrying(actual: Poll<io::Result<RouteEvent>>, expected: io::ErrorKind) {
    assert!(
        matches!(actual, Poll::Ready(Ok(RouteEvent::Retrying(error))) if error.kind() == expected),
        "expected a retry after {expected:?}"
    );
}

async fn after_retry_delay(
    monitor: &mut Monitor<Source>,
    cx: &mut Context<'_>,
    subscribe: impl Fn() -> io::Result<Source> + Copy,
    delay: Duration,
) -> Poll<io::Result<RouteEvent>> {
    let tick = Duration::from_millis(1);
    assert!(monitor.poll(cx, subscribe).is_pending());
    advance(delay - tick).await;
    assert!(
        monitor.poll(cx, subscribe).is_pending(),
        "retry occurred before {delay:?}"
    );
    advance(tick).await;
    monitor.poll(cx, subscribe)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retries_cap_then_reset_after_a_healthy_subscription() -> io::Result<()> {
    let transient = io::ErrorKind::OutOfMemory;
    let (mut monitor, initial) = Monitor::<Source>::start(|| Err(transient.into()))?;
    assert!(
        matches!(initial, Some(RouteEvent::Retrying(error)) if error.kind() == transient),
        "startup must preserve the first native failure"
    );

    let first = Rc::new(Native::default());
    let second = Rc::new(Native::default());
    let attempts = Cell::new(0);
    let subscribe = || {
        attempts.set(attempts.get() + 1);
        match attempts.get() {
            8 => Ok(Source(first.clone())),
            9 => Ok(Source(second.clone())),
            _ => Err(transient.into()),
        }
    };
    let mut cx = Context::from_waker(Waker::noop());
    for (index, delay) in [
        INITIAL_RETRY,
        INITIAL_RETRY * 2,
        INITIAL_RETRY * 4,
        INITIAL_RETRY * 8,
        INITIAL_RETRY * 16,
        INITIAL_RETRY * 32,
        MAX_RETRY,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            after_retry_delay(&mut monitor, &mut cx, subscribe, delay)
                .await
                .is_pending(),
            "repeated temporary failures do not emit repeated hints"
        );
        assert_eq!(
            attempts.get(),
            index + 1,
            "expected one attempt at {delay:?}"
        );
    }
    assert!(
        matches!(
            after_retry_delay(&mut monitor, &mut cx, subscribe, MAX_RETRY).await,
            Poll::Ready(Ok(RouteEvent::Restored))
        ),
        "the retry stays capped until the source can reopen"
    );

    first.change.set(Some(Ok(())));
    assert!(matches!(
        monitor.poll(&mut cx, subscribe),
        Poll::Ready(Ok(RouteEvent::Changed))
    ));

    advance(MAX_RETRY).await;
    first.change.set(Some(Err(transient.into())));
    retrying(monitor.poll(&mut cx, subscribe), transient);
    assert!(
        matches!(
            after_retry_delay(&mut monitor, &mut cx, subscribe, INITIAL_RETRY).await,
            Poll::Ready(Ok(RouteEvent::Restored))
        ),
        "a healthy subscription clears the old retry backoff"
    );
    assert_eq!(first.close_calls.get(), 1);
    second.change.set(Some(Ok(())));
    assert!(matches!(
        monitor.poll(&mut cx, subscribe),
        Poll::Ready(Ok(RouteEvent::Changed))
    ));
    monitor.close()?;
    assert_eq!(second.close_calls.get(), 1);
    assert_eq!(attempts.get(), 9, "no extra native owners were opened");
    Ok(())
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_failure_blocks_reopening_and_shutdown_retries_the_original_owner() -> io::Result<()>
{
    let owner = Rc::new(Native::default());
    let (mut monitor, initial) = Monitor::start(|| Ok(Source(owner.clone())))?;
    assert!(initial.is_none());
    let mut cx = Context::from_waker(Waker::noop());
    let unexpected = Cell::new(0);
    let subscribe = || {
        unexpected.set(unexpected.get() + 1);
        Ok(Source(Rc::new(Native::default())))
    };

    owner
        .change
        .set(Some(Err(io::ErrorKind::ConnectionReset.into())));
    owner.close_error.set(Some(io::ErrorKind::Interrupted));
    let Poll::Ready(Err(retirement)) = monitor.poll(&mut cx, subscribe) else {
        return Err(io::Error::other(
            "failed native retirement was not reported",
        ));
    };
    assert_eq!(retirement.kind(), io::ErrorKind::Interrupted);
    let original = retirement
        .get_ref()
        .and_then(|error| error.downcast_ref::<RetirementError>())
        .ok_or_else(|| io::Error::other("native retirement lost its original causes"))?;
    assert_eq!(original.receive.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(original.cleanup.kind(), io::ErrorKind::Interrupted);
    assert_eq!(owner.close_calls.get(), 1);
    assert!(monitor.poll(&mut cx, subscribe).is_pending());
    advance(MAX_RETRY * 2).await;
    assert!(monitor.poll(&mut cx, subscribe).is_pending());
    assert_eq!(unexpected.get(), 0, "an unretired owner blocks reopen");

    assert_eq!(
        owner.close_calls.get(),
        1,
        "retirement awaits explicit shutdown"
    );
    assert_eq!(
        monitor.close().err().map(|error| error.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    assert_eq!(owner.close_calls.get(), 2);

    owner.close_error.set(None);
    monitor.close()?;
    assert_eq!(owner.close_calls.get(), 3);
    monitor.close()?;
    assert_eq!(owner.close_calls.get(), 3);
    assert_eq!(unexpected.get(), 0, "shutdown never opens a replacement");
    Ok(())
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unsupported_platform_does_not_schedule_retries() -> io::Result<()> {
    let (mut monitor, initial) =
        Monitor::<Source>::start(|| Err(io::ErrorKind::Unsupported.into()))?;
    assert!(matches!(
        initial,
        Some(RouteEvent::Unavailable(error)) if error.kind() == io::ErrorKind::Unsupported
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let spawned = Cell::new(false);
    let subscribe = || {
        spawned.set(true);
        Ok(Source(Rc::new(Native::default())))
    };
    assert!(monitor.poll(&mut cx, subscribe).is_pending());
    advance(MAX_RETRY * 2).await;
    assert!(monitor.poll(&mut cx, subscribe).is_pending());
    assert!(!spawned.get());
    monitor.close()?;
    Ok(())
}
