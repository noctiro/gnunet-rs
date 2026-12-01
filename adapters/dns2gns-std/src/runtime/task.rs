//! One original query future and its listener-bound reply.

use super::listener::{Listener, ReplyPath};
use crate::{
    RequestError, RequestReport, StopReason,
    request::{Completion, Reply},
};
use std::{
    cell::Cell,
    future::Future,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};
use tokio::time::{Instant, Sleep};

#[expect(
    clippy::large_enum_variant,
    reason = "A reply retains its original budget and diagnostics without another allocation"
)]
enum State {
    Running(Pin<Box<dyn Future<Output = Completion>>>),
    QueryComplete(Completion),
}

pub(super) enum Step {
    ReplyReady,
    Finished,
}

pub(super) struct Task {
    hard: Instant,
    alarm: Pin<Box<Sleep>>,
    cancel: Rc<Cell<Option<StopReason>>>,
    reply_path: ReplyPath,
    state: State,
}

impl Task {
    pub(super) fn new(
        hard: Instant,
        cancel: Rc<Cell<Option<StopReason>>>,
        reply_path: ReplyPath,
        future: impl Future<Output = Completion> + 'static,
    ) -> Self {
        Self {
            hard,
            alarm: Box::pin(tokio::time::sleep_until(hard)),
            cancel,
            reply_path,
            state: State::Running(Box::pin(future)),
        }
    }

    pub(super) fn stop(&self, reason: StopReason) {
        if self.cancel.get().is_none() {
            self.cancel.set(Some(reason));
        }
    }

    pub(super) fn poll_stopping(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Option<Listener>; 2],
    ) -> Poll<Step> {
        if self.cancel.get().is_none()
            && (Instant::now() >= self.hard || self.alarm.as_mut().poll(cx).is_ready())
        {
            self.stop(StopReason::NativeDeadline);
        }
        if self.cancel.get().is_some() {
            self.poll(cx, listeners)
        } else {
            Poll::Pending
        }
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Option<Listener>; 2],
    ) -> Poll<Step> {
        match &mut self.state {
            State::Running(future) => {
                let mut completion = ready!(future.as_mut().poll(cx));
                let step = if completion.reply.is_some() {
                    Step::ReplyReady
                } else {
                    completion.report.error.get_or_insert(RequestError::Closed);
                    Step::Finished
                };
                self.state = State::QueryComplete(completion);
                if matches!(step, Step::ReplyReady) {
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(step)
            }
            State::QueryComplete(completion) => {
                let Completion { report, reply } = completion;
                if let Some(Reply { bytes, budget }) = reply {
                    if let Err(error) = budget
                        .poll_guard(cx)
                        .and_then(|()| budget.now().map(|_| ()))
                    {
                        report.error = Some(error);
                    } else if let Some(socket) = listeners[report.listener].as_ref() {
                        // The original native deadline was rechecked after the clock sample.
                        match ready!(socket.poll_send(cx, &self.reply_path, bytes)) {
                            Ok(written) if written == bytes.len() => {
                                report.sent_bytes = Some(written);
                            }
                            Ok(_) => {
                                report.error = Some(RequestError::Send(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "short DNS UDP datagram send",
                                )));
                            }
                            Err(error) => report.error = Some(RequestError::Send(error)),
                        }
                    } else {
                        report.error = Some(RequestError::Closed);
                    }
                }
                Poll::Ready(Step::Finished)
            }
        }
    }

    pub(super) fn into_report(self) -> Option<RequestReport> {
        match self.state {
            State::QueryComplete(completion) => Some(completion.report),
            State::Running(_) => None,
        }
    }
}
