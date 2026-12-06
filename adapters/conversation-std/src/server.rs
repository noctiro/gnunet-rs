mod line;
mod lines;

use self::line::{Line, Retired};
use self::lines::Lines;
use crate::run::{self, Arrival, Events, Registry};
use crate::{Error, Event, Limits, Progress, Report, Sources};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection, SocketEvent},
    credentials::UnixAccess,
    framing::{Accounting, Budget, Framed, Limits as Framing},
    service::{Listener, PeerAddress, ServiceOptions, ShutdownMode},
};
use gnunet_types::Error as Fault;
use std::{
    future::{Future, poll_fn},
    mem::{size_of, size_of_val},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::time::{Instant, Sleep};

#[derive(Clone, Copy)]
enum Turn {
    Line,
    Listener,
}

impl Turn {
    const fn other(self) -> Self {
        match self {
            Self::Line => Self::Listener,
            Self::Listener => Self::Line,
        }
    }
}

/// Fair explicitly polled native service. Each active line owns one pinned
/// local future; neither native dependency nor media work is spawned or detached.
pub struct Server {
    sources: Sources,
    limits: Limits,
    options: ServiceOptions,
    unix: UnixAccess,
    accept: AcceptState,
    clients: Lines,
    registry: Rc<Registry>,
    next: Option<u64>,
    first: Turn,
    listener_cursor: usize,
    shutdown: Option<ShutdownMode>,
    timer: Pin<Box<Sleep>>,
    waker: Option<Waker>,
    report: Report,
}
impl Server {
    /// Reserve bounded owner metadata and selected endpoints. READY describes
    /// IPC admission only; no PILS identity, channel, media or device is implied.
    pub fn new(
        sources: Sources,
        limits: Limits,
        options: ServiceOptions,
        unix: UnixAccess,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let base = sources
            .fixed_bytes
            .checked_add(size_of::<Self>())
            .and_then(|n| n.checked_add(size_of::<Sleep>()))
            .ok_or(Fault::Overflow)?;
        let fixed = |table: usize| base.checked_add(table).ok_or(Fault::Overflow);
        Registry::plan(
            limits,
            fixed(Lines::planned_storage_bytes(limits.clients)?)?,
        )?;
        let clients = Lines::new(limits.clients)?;
        let fixed = fixed(clients.storage_commitment_bytes()?)?;
        let registry = Rc::new(Registry::new(limits, fixed)?);
        Ok(Self {
            sources,
            limits,
            options,
            unix,
            accept: AcceptState::default(),
            clients,
            registry,
            next: Some(1),
            first: Turn::Line,
            listener_cursor: 0,
            shutdown: None,
            timer: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
            waker: None,
            report: Report::default(),
        })
    }
    /// Same caller-selected shared clock, without another subscription.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn gnunet_service_runtime::clock::RuntimeClock> {
        self.sources.clock()
    }
    /// Actual IPC admission initialization only. Caller must bind real listeners.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.shutdown.is_none() && self.registry.healthy()
    }
    /// Actual bounded aggregate terminal facts.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Admit an actual canonical stream after standard TCP/Unix access policy.
    /// First original time is captured before diagnostics/providers/allocation.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<u64>, Error> {
        let admitted = self.admit_connection(accepted, observe)?;
        if admitted.is_some() {
            self.wake_owner();
        }
        Ok(admitted)
    }

    fn admit_connection(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<u64>, Error> {
        let arrival = Arrival::capture(self.sources.clock.as_ref(), &self.limits)?;
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(diagnostic)));
        }
        let allowed = match address {
            PeerAddress::Tcp(ip) => self.options.access.allows(ip.ip()),
            PeerAddress::Unix => self.unix.allows(&connection)?,
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if !self.ready() {
            return Err(Fault::Closed.into());
        }
        if !self.clients.has_room() {
            return Err(Fault::Capacity.into());
        }
        let id = self.next.ok_or(Fault::Overflow)?;
        let (lease, quota) = self.registry.line(id)?;
        let startup = arrival.start()?;
        let control = startup.control();
        let io = Framed::new(
            connection,
            Framing {
                frame_bytes: self.limits.frame_bytes,
                ordinary: Budget {
                    frames: 1,
                    bytes: self.limits.frame_bytes,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: self.limits.io_slice_bytes,
            },
        )?;
        let events = Rc::new(Events::new(
            self.limits
                .core
                .calls
                .checked_add(2)
                .ok_or(Fault::Overflow)?,
        )?);
        let future = run::run(
            io,
            self.sources.duplicate()?,
            self.limits,
            startup,
            quota,
            events.clone(),
            self.options.tolerant,
        );
        let admission_bytes = self.limits.admission_bytes()?;
        let event_bytes = events.retained()?;
        if size_of_val(&future)
            .checked_add(admission_bytes)
            .and_then(|n| n.checked_add(event_bytes))
            .is_none_or(|n| n > self.limits.line_bytes)
        {
            return Err(Fault::Capacity.into());
        }
        control.check(self.sources.clock.as_ref(), false)?;
        self.clients
            .insert(|| Line::new(id, lease, events, control, future))?;
        self.next = id.checked_add(1);
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(id));
        Ok(Some(id))
    }
    fn finished(
        &mut self,
        Retired { id, report, lease }: Retired,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        if report.physical_closed {
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
        }
        self.report.calls_started = self
            .report
            .calls_started
            .saturating_add(report.calls_started);
        self.report.calls_closed = self.report.calls_closed.saturating_add(report.calls_closed);
        self.report.client_frames_written = self
            .report
            .client_frames_written
            .saturating_add(report.client_frames_written);
        self.report.peer_frames_written = self
            .report
            .peer_frames_written
            .saturating_add(report.peer_frames_written);
        if report.primary.is_some() {
            self.report.failed = self.report.failed.saturating_add(1);
        }
        self.report.undrained = self.report.undrained.saturating_add(report.undrained);
        let fatal = report.undrained != 0
            || !report.physical_closed
            || !report.cadet_closed
            || !report.pils_closed;
        observe(Event::Closed { client: id, report });
        drop(lease);
        if fatal || !self.registry.healthy() {
            self.request_shutdown(ShutdownMode::Immediate);
            Err(Fault::NotReady.into())
        } else {
            Ok(())
        }
    }
    /// Stop admission; Immediate fences all old native IO before any new poll.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown == Some(mode) || self.shutdown == Some(ShutdownMode::Immediate) {
            return;
        }
        self.shutdown = Some(mode);
        if mode == ShutdownMode::Immediate {
            self.clients.cancel();
        }
        self.wake_owner();
    }

    fn wake_owner(&self) {
        if let Some(w) = &self.waker {
            w.wake_by_ref();
        }
    }

    fn poll_listeners(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event),
    ) -> Poll<()> {
        if self.shutdown.is_some() || !self.accept.ready() || !self.clients.has_room() {
            return Poll::Pending;
        }
        for offset in 0..listeners.len() {
            let index = (self.listener_cursor + offset) % listeners.len();
            let Poll::Ready(accepted) = listeners[index].poll_canonical_connection(cx) else {
                continue;
            };
            self.listener_cursor = (index + 1) % listeners.len();
            match accepted {
                Err(error) => observe(Event::Socket(self.accept.failed(error))),
                Ok(accepted) => {
                    if let Err(error) = self.admit_connection(accepted, observe) {
                        observe(Event::AdmissionFailed(error));
                    }
                }
            }
            return Poll::Ready(());
        }
        Poll::Pending
    }
    /// Fair observation of retained Lines and caller-owned real listeners.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        match &mut self.waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => self.waker = Some(cx.waker().clone()),
        }
        if wait.is_some_and(|t| Instant::now() >= t) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if !self.registry.healthy() {
            self.request_shutdown(ShutdownMode::Immediate);
        }
        for turn in [self.first, self.first.other()] {
            let activity = match turn {
                Turn::Line => match self.clients.poll(cx, observe)? {
                    Poll::Pending => false,
                    Poll::Ready(retired) => {
                        if let Some(retired) = retired {
                            self.finished(retired, observe)?;
                        }
                        true
                    }
                },
                Turn::Listener => self.poll_listeners(cx, listeners, observe).is_ready(),
            };
            if activity {
                self.first = turn.other();
                return Poll::Ready(Ok(Progress::Activity));
            }
        }
        if self.shutdown.is_some() && self.clients.is_empty() {
            return Poll::Ready(
                if self.registry.pending() == 0 && self.report.undrained == 0 {
                    Ok(Progress::Stopped)
                } else {
                    Err(Fault::NotReady.into())
                },
            );
        }
        if let Some(at) = wait {
            self.timer.as_mut().reset(at);
            if self.timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(Progress::WaitDeadline));
            }
        }
        Poll::Pending
    }
    /// Cancellation-safe wait; it retains all original cursors and call/source IDs.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        mut observe: impl FnMut(Event),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, wait, &mut observe)).await
    }
    /// Independently attempt every original physical/core retirement clock-free.
    /// A first failure never skips later owners; no fake Stopped receipt is made.
    pub fn shutdown(&mut self, mut observe: impl FnMut(Event)) -> Result<Report, Error> {
        self.request_shutdown(ShutdownMode::Immediate);
        let mut first = None;
        for index in self.clients.slots() {
            let retired = self.clients.retire_slot(index, &mut observe);
            if let Err(error) = retired.map_err(Error::from).and_then(|retired| {
                retired.map_or(Ok(()), |retired| self.finished(retired, &mut observe))
            }) {
                first.get_or_insert(error);
            }
        }
        if self.registry.pending() != 0 || self.report.undrained != 0 || !self.registry.healthy() {
            first.get_or_insert_with(|| Fault::NotReady.into());
        }
        if let Some(error) = first {
            if !self.clients.is_empty() {
                self.wake_owner();
            }
            Err(error)
        } else {
            Ok(self.report)
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _retired = self.shutdown(|_| {});
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_client_host::EndpointSource;
    use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};

    #[test]
    fn server_rejects_a_budget_that_cannot_retain_one_line() -> Result<(), Error> {
        let defaults = Limits::default();
        let limits = Limits {
            clients: 1,
            total_retained_bytes: defaults.line_bytes,
            ..defaults
        };
        limits.validate()?;
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let sources = Sources::new(
            EndpointSource::unix_with_clock("cadet.sock".into(), clock.clone()),
            EndpointSource::unix_with_clock("pils.sock".into(), clock),
        )?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let _entry = runtime.enter();
        let result = Server::new(
            sources,
            limits,
            ServiceOptions::default(),
            UnixAccess::default(),
        );
        assert!(matches!(result, Err(Error::Protocol(Fault::Capacity))));
        Ok(())
    }
}
