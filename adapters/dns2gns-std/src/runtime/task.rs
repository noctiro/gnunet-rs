//! One original query future and its listener-bound reply.

use super::listener::{Listener, ReplyRoute};
use crate::{
    RequestError, RequestReport, SharedRequestReport, StopReason,
    budget::Lifetime,
    request::{Completion, Reply},
};
use std::{
    future::Future,
    io, mem,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};
use tokio::time::Instant;
use triomphe::UniqueArc;

enum State {
    Running(Pin<Box<dyn Future<Output = Completion>>>),
    Sending(Delivery),
    Finished,
}

// Keep the report in its publication allocation while the socket is pending.
// The query future and its larger scratch state have already been dropped.
struct Delivery {
    reply: Reply,
    report: UniqueArc<RequestReport>,
}

impl Delivery {
    fn new(reply: Reply, report: RequestReport) -> Self {
        Self {
            reply,
            report: UniqueArc::new(report),
        }
    }

    fn poll_datagram(
        &mut self,
        cx: &mut Context<'_>,
        route: &ReplyRoute,
        listeners: &[Option<Listener>; 2],
    ) -> Poll<Result<usize, RequestError>> {
        self.reply.budget.poll_guard(cx)?;
        self.reply.budget.now()?;
        // The original native deadline was rechecked after the clock sample.
        let bytes = self.reply.payload.bytes();
        let result = match ready!(route.poll_send(cx, listeners, bytes)) {
            Ok(written) if written == bytes.len() => Ok(written),
            Ok(_) => Err(RequestError::Send(io::Error::new(
                io::ErrorKind::WriteZero,
                "short DNS UDP datagram send",
            ))),
            Err(error) => Err(error),
        };
        Poll::Ready(result)
    }

    fn finish(mut self, result: Result<usize, RequestError>) -> SharedRequestReport {
        match result {
            Ok(written) => self.report.sent_bytes = Some(written),
            Err(error) => self.report.error = Some(error),
        }
        SharedRequestReport::publish(self.report)
    }
}

pub(super) enum Step {
    ReplyReady,
    Finished(SharedRequestReport),
}

pub(super) struct Task {
    lifetime: Rc<Lifetime>,
    reply_route: ReplyRoute,
    state: State,
}

impl Task {
    pub(super) fn new<F: Future<Output = Completion> + 'static>(
        lifetime: Lifetime,
        reply_route: ReplyRoute,
        run: impl FnOnce(Rc<Lifetime>) -> F,
    ) -> Self {
        let lifetime = Rc::new(lifetime);
        let future = run(lifetime.clone());
        Self {
            lifetime,
            reply_route,
            state: State::Running(Box::pin(future)),
        }
    }

    pub(super) fn stop(&self, reason: StopReason) {
        self.lifetime.stop(reason);
    }

    pub(super) fn stopped(&self) -> bool {
        self.lifetime.stopped()
    }

    pub(super) fn hard(&self) -> Instant {
        self.lifetime.hard()
    }

    pub(super) fn poll_stopping(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Option<Listener>; 2],
    ) -> Poll<Step> {
        if self.lifetime.check_native().is_ok() {
            Poll::Pending
        } else {
            self.poll(cx, listeners)
        }
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Option<Listener>; 2],
    ) -> Poll<Step> {
        match mem::replace(&mut self.state, State::Finished) {
            State::Running(mut future) => {
                let Poll::Ready(Completion { mut report, reply }) = future.as_mut().poll(cx) else {
                    self.state = State::Running(future);
                    return Poll::Pending;
                };
                drop(future);
                let step = if let Some(reply) = reply {
                    self.state = State::Sending(Delivery::new(reply, report));
                    cx.waker().wake_by_ref();
                    Step::ReplyReady
                } else {
                    report.error.get_or_insert(RequestError::Closed);
                    Step::Finished(SharedRequestReport::new(report))
                };
                Poll::Ready(step)
            }
            State::Sending(mut delivery) => {
                let Poll::Ready(result) = delivery.poll_datagram(cx, &self.reply_route, listeners)
                else {
                    self.state = State::Sending(delivery);
                    return Poll::Pending;
                };
                Poll::Ready(Step::Finished(delivery.finish(result)))
            }
            State::Finished => Poll::Pending,
        }
    }
}
