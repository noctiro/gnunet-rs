//! Fair service/auxiliary I/O while honoring the caller's stop subscription.
use crate::{
    Failure,
    server::{Event, Progress, Server},
};
use gnunet_service_runtime::service::Listener;
use std::{
    future::{Future, poll_fn},
    task::{Context, Poll},
};
use tokio::time::Instant;

pub(crate) struct Drive<'a, 's> {
    pub server: &'a mut Server,
    pub listeners: &'a [Listener<'s>],
    pub until: Option<Instant>,
    pub auxiliary_first: bool,
}

pub(crate) enum Turn {
    Stop,
    Auxiliary,
    Server(Progress),
}

pub(crate) async fn turn(
    input: Drive<'_, '_>,
    mut should_stop: impl FnMut(&mut Context<'_>) -> Poll<Result<(), Failure>>,
    mut observe: impl FnMut(Event),
    auxiliary: impl Future<Output = Result<(), Failure>>,
) -> Result<Turn, Failure> {
    let Drive {
        server,
        listeners,
        until,
        auxiliary_first,
    } = input;
    let mut auxiliary = std::pin::pin!(auxiliary);
    poll_fn(|cx| {
        for n in 0..2 {
            if let Poll::Ready(result) = should_stop(cx) {
                return Poll::Ready(result.map(|()| Turn::Stop));
            }
            if (n == 0) == auxiliary_first {
                if let Poll::Ready(result) = auxiliary.as_mut().poll(cx) {
                    return Poll::Ready(result.map(|()| Turn::Auxiliary));
                }
            } else if let Poll::Ready(result) = server.poll(cx, listeners, until, &mut observe) {
                return Poll::Ready(result.map(Turn::Server));
            }
        }
        Poll::Pending
    })
    .await
}
