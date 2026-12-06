//! Foreground stop, address publication and Resolver polling.

use super::{Diagnostic, Observers, drain_timeout};
use crate::{Error, Progress, Runtime, runtime::TransportTurn};
use gnunet_pils_host::client;
use gnunet_resolver_broker::Driver;
use gnunet_service_runtime::{accepted::SocketEvent, service::Listener};
use gnunet_transport_ipc_host::TurnProgress;
use gnunet_types::Error as ProtocolError;
use std::{
    future::Future,
    io,
    num::NonZeroU64,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep, sleep_until};

pub(super) type Failure = Box<dyn std::error::Error>;
pub(super) type NativePoll<'observer, 'id> = dyn FnMut(&mut Context<'_>, TransportTurn<'_, '_, 'id>) -> Poll<Result<TurnProgress, Error>>
    + 'observer;

pub(super) enum Signal {
    Activity,
    Activated([u8; 32]),
    Stop,
    Drained,
}

pub(super) trait Drive<'id> {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        runtime: &mut Runtime<'id>,
        native: &mut NativePoll<'_, 'id>,
    ) -> Poll<Result<Signal, Failure>>;
}

pub(super) fn plain(
    cx: &mut Context<'_>,
    turn: TransportTurn<'_, '_, '_>,
) -> Poll<Result<TurnProgress, Error>> {
    turn.poll(cx)
        .map_ok(TurnProgress::Settled)
        .map_err(Error::from)
}

pub(super) struct Control<'a, 'listener, Stop, Start, Socket, Pils, Diagnostics> {
    pub(super) stop: Pin<&'a mut Stop>,
    pub(super) publication: Pin<&'a mut Option<Start>>,
    pub(super) observers: Observers<Socket, Pils, Diagnostics>,
    pub(super) resolver: Driver<128, 256>,
    pub(super) transport: &'a [Listener<'listener>],
    pub(super) peerstore: &'a [Listener<'listener>],
    pub(super) stopped_at: Option<Instant>,
    pub(super) alarm: Option<Pin<Box<Sleep>>>,
}

impl<Stop, Start, Socket, Pils, Diagnostics>
    Control<'_, '_, Stop, Start, Socket, Pils, Diagnostics>
{
    pub(super) fn begin_drain(
        &mut self,
        runtime: &mut Runtime<'_>,
        budget: NonZeroU64,
    ) -> Result<(), Error> {
        let stopped = self.stopped_at.unwrap_or_else(Instant::now);
        let end = stopped
            .checked_add(Duration::from_micros(budget.get()))
            .ok_or(ProtocolError::Overflow)?;
        let remaining = end.saturating_duration_since(Instant::now());
        let micros = u64::try_from(remaining.as_micros()).map_err(|_| ProtocolError::Overflow)?;
        runtime.begin_shutdown(NonZeroU64::new(micros).ok_or_else(drain_timeout)?)?;
        self.alarm = Some(Box::pin(sleep_until(end)));
        Ok(())
    }
}

impl<'id, Stop, Start, Socket, Pils, Diagnostics> Drive<'id>
    for Control<'_, '_, Stop, Start, Socket, Pils, Diagnostics>
where
    Stop: Future<Output = io::Result<()>>,
    Start: Future<Output = ()>,
    Socket: FnMut(SocketEvent),
    Pils: for<'pils> FnMut(client::Progress<'pils>),
    Diagnostics: FnMut(Diagnostic),
{
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        runtime: &mut Runtime<'id>,
        native: &mut NativePoll<'_, 'id>,
    ) -> Poll<Result<Signal, Failure>> {
        let complete = runtime.drain_completed();
        if let Some(alarm) = &mut self.alarm {
            if !complete
                && (Instant::now() >= alarm.deadline() || alarm.as_mut().poll(cx).is_ready())
            {
                return Poll::Ready(Err(drain_timeout().into()));
            }
        } else {
            if self.stopped_at.is_some() {
                return Poll::Ready(Ok(Signal::Stop));
            }
            if let Poll::Ready(result) = self.stop.as_mut().poll(cx) {
                self.stopped_at = Some(Instant::now());
                return Poll::Ready(result.map(|()| Signal::Stop).map_err(Failure::from));
            }
            if let Some(start) = self.publication.as_mut().as_pin_mut()
                && start.poll(cx).is_ready()
            {
                self.publication.set(None);
                runtime.start_address_publication();
            }
        }
        let resolution = if complete {
            false
        } else {
            match self.resolver.poll_waiting(cx, None, &mut |_| {}) {
                Poll::Ready(result) => {
                    result?;
                    true
                }
                Poll::Pending => false,
            }
        };
        if !complete
            && self
                .alarm
                .as_ref()
                .is_some_and(|alarm| Instant::now() >= alarm.deadline())
        {
            return Poll::Ready(Err(drain_timeout().into()));
        }
        let signal = match runtime.poll_with_native(
            cx,
            self.transport,
            self.peerstore,
            &mut self.observers.socket,
            native,
        ) {
            Poll::Ready(step) => match step? {
                Progress::Activated(peer) => Signal::Activated(peer),
                Progress::Drained { .. } | Progress::Closed => Signal::Drained,
                Progress::Pils(original) => {
                    (self.observers.pils)(original);
                    Signal::Activity
                }
                Progress::OwnPublicationNotice(original) => {
                    (self.observers.runtime)(Diagnostic::OwnPublication(original));
                    Signal::Activity
                }
                Progress::AddressRejected(original) => {
                    (self.observers.runtime)(Diagnostic::AddressRejected(original));
                    Signal::Activity
                }
                _ => Signal::Activity,
            },
            Poll::Pending if resolution => Signal::Activity,
            Poll::Pending => return Poll::Pending,
        };
        Poll::Ready(Ok(signal))
    }
}
