//! Bounded fair caller polling. No native request future is detached or spawned.
mod listener;
mod task;
#[cfg(test)]
mod tests;

use crate::{
    BindOptions, Binding, Event, Failure, Limits, Ports, Progress, Report, RequestError,
    RequestReport, StopReason,
    budget::duration_micros,
    request::{self, Routes},
};
use gnunet_dnsstub_host::DatagramScratch;
use gnunet_resources::PackedSlots;
use gnunet_types::Error as Fault;
use listener::Listener;
use std::{
    cell::Cell,
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};
use task::{Step as TaskStep, Task};
use tokio::time::Instant;

/// One original gateway. Every active slot retains its exact original future
/// through cancellation; diagnostic serials never reconstruct native authority.
pub struct Runtime {
    listeners: [Option<Listener>; 2],
    routes: Arc<Routes>,
    limits: Limits,
    tasks: PackedSlots<Task>,
    buffer: Vec<u8>,
    serial: u64,
    task_cursor: usize,
    listener_cursor: usize,
    receive_first: bool,
    closing: bool,
    closed: bool,
    report: Report,
}
impl Runtime {
    /// Bind both original configured families independently. IPv6 is explicitly
    /// V6ONLY before bind. A successful other family preserves a failed errno.
    pub fn new(bindings: BindOptions, ports: Ports, limits: Limits) -> Result<Self, Failure> {
        let fail = |cause| Failure {
            cause,
            report: None,
        };
        if limits.requests == 0 || limits.requests > 4096 || limits.packet.maximum_gns_bytes == 0 {
            return Err(fail(RequestError::Protocol(Fault::InvalidInput)));
        }
        limits
            .packet
            .validate()
            .map_err(|e| fail(RequestError::Protocol(e)))?;
        let datagrams = DatagramScratch::new(limits.packet.maximum_packet_bytes)
            .map_err(|e| fail(RequestError::Protocol(e)))?;
        duration_micros(limits.request_lifetime).map_err(|e| fail(RequestError::Protocol(e)))?;
        duration_micros(limits.vpn_lease).map_err(|e| fail(RequestError::Protocol(e)))?;
        limits
            .vpn_profile
            .validate()
            .map_err(|e| fail(RequestError::Protocol(e)))?;
        for source in [&ports.gns, &ports.identity, &ports.vpn] {
            if !Arc::ptr_eq(&ports.clock, &source.clock()) {
                return Err(fail(RequestError::Protocol(Fault::Conflict)));
            }
        }
        let tasks = PackedSlots::new(limits.requests)
            .map_err(|error| fail(RequestError::Protocol(error)))?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(limits.packet.maximum_packet_bytes + 1)
            .map_err(|_| fail(RequestError::Protocol(Fault::Capacity)))?;
        buffer.resize(limits.packet.maximum_packet_bytes + 1, 0);
        let (v4, b4) = bind(SocketAddr::V4(bindings.ipv4));
        let (v6, b6) = bind(SocketAddr::V6(bindings.ipv6));
        let report = Report {
            bindings: [b4, b6],
            received: 0,
            sent: 0,
            failed: 0,
            active: 0,
            first_failure: None,
            listener_errors: [None, None],
            datagram_errors: Default::default(),
            unresolved: 0,
            quiescent: false,
            listeners_released: false,
        };
        if v4.is_none() && v6.is_none() {
            return Err(Failure {
                cause: RequestError::Closed,
                report: Some(Box::new(Report {
                    quiescent: true,
                    listeners_released: true,
                    ..report
                })),
            });
        }
        Ok(Self {
            listeners: [v4, v6],
            routes: Arc::new(Routes { ports, datagrams }),
            limits,
            tasks,
            buffer,
            serial: 0,
            task_cursor: 0,
            listener_cursor: 0,
            receive_first: true,
            closing: false,
            closed: false,
            report,
        })
    }
    /// Actual bounded snapshot; local quiescence is distinct from remote work.
    #[must_use]
    pub fn report(&self) -> &Report {
        &self.report
    }
    /// Permanent caller stop. No clock sample, new request or new timer occurs.
    /// Listener release and cancellation do not revoke already allocated VPN leases.
    pub fn begin_close(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.listeners = [None, None];
        self.report.listeners_released = true;
        for task in self.tasks.values() {
            task.stop(StopReason::Shutdown);
        }
    }
    /// Native first: register original timers and drive only expired/canceled
    /// original futures through synchronous source retirement. No clock is needed.
    pub fn poll_native_guard(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut impl FnMut(Event),
    ) -> Option<Progress> {
        if self.closed {
            return None;
        }
        self.poll_tasks(cx, observer, Task::poll_stopping)
    }
    /// Drive one fair native/query/send step. Each observable event returns
    /// immediately, allowing the original caller's permanent Logger gate.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        if self.closing {
            return self.poll_close(cx, observer);
        }
        if let Some(progress) = self.poll_native_guard(cx, observer) {
            return Poll::Ready(Ok(progress));
        }
        if self.listeners.iter().all(Option::is_none) {
            self.begin_close();
            return Poll::Ready(Err(Failure {
                cause: RequestError::Closed,
                report: None,
            }));
        }
        let receive_first = self.receive_first;
        self.receive_first = !self.receive_first;
        for class in 0..2 {
            if (class == 0) == receive_first {
                if let Poll::Ready(progress) = self.receive(cx, observer) {
                    return Poll::Ready(Ok(progress));
                }
            } else if let Some(progress) = self.poll_tasks(cx, observer, Task::poll) {
                return Poll::Ready(Ok(progress));
            }
        }
        Poll::Pending
    }
    /// Clock-free original-owner close. Cancellation is rechecked at every
    /// retained future poll; no timeout is reported as an observed completion.
    pub fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        self.begin_close();
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if let Some(progress) = self.poll_native_guard(cx, observer) {
            return Poll::Ready(Ok(progress));
        }
        if !self.tasks.is_empty() {
            return Poll::Pending;
        }
        self.closed = true;
        self.report.quiescent = true;
        self.report.active = 0;
        observer(Event::Closed);
        Poll::Ready(Ok(Progress::Closed))
    }
    /// Only an actual local terminal observation, never a lease-revocation ACK.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    /// Consume all remaining physical owners. If the caller stops observing
    /// before close completes, unresolved counts remain explicit and quiescent
    /// stays false. Dropping an original future is not a successful retirement.
    #[must_use]
    pub fn into_report(mut self) -> Report {
        self.begin_close();
        let unresolved = self.tasks.len();
        self.tasks.clear();
        self.report.unresolved = unresolved;
        self.report.active = 0;
        self.report.quiescent = self.closed && unresolved == 0;
        self.report
    }
    fn finish(&mut self, report: RequestReport, observer: &mut impl FnMut(Event)) {
        let report = Arc::new(report);
        {
            let runtime = &mut self.report;
            runtime.active = self.tasks.len();
            if report.sent_bytes.is_some() {
                runtime.sent = runtime.sent.saturating_add(1);
            } else {
                runtime.failed = runtime.failed.saturating_add(1);
            }
            if has_diagnostics(&report) && runtime.first_failure.is_none() {
                runtime.first_failure = Some(report.clone());
            }
        }
        observer(Event::Request(report));
    }
    fn poll_tasks(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut impl FnMut(Event),
        poll: impl Fn(&mut Task, &mut Context<'_>, &[Option<Listener>; 2]) -> Poll<TaskStep>,
    ) -> Option<Progress> {
        let mut next = self.task_cursor;
        for _ in 0..self.tasks.len() {
            // Keep the original slot order when packed rows move on removal.
            let slot = self
                .tasks
                .first_slot_from(next)
                .or_else(|| self.tasks.first_slot_from(0))?;
            next = slot.after();
            let task = self.tasks.get_mut(slot)?;
            let Poll::Ready(step) = poll(task, cx, &self.listeners) else {
                continue;
            };
            self.task_cursor = next;
            if matches!(step, TaskStep::Finished)
                && let Some(report) = self
                    .tasks
                    .remove_retaining_initial_capacity(slot)
                    .and_then(Task::into_report)
            {
                self.tasks.reclaim_sparse_capacity();
                self.finish(report, observer);
            }
            return Some(Progress::Activity);
        }
        None
    }
    fn receive(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut impl FnMut(Event),
    ) -> Poll<Progress> {
        if self.tasks.is_full() {
            return Poll::Pending;
        }
        for offset in 0..2 {
            let index = (self.listener_cursor + offset) % 2;
            let Some(socket) = self.listeners[index].as_ref() else {
                continue;
            };
            let result = socket.poll_recv(cx, &mut self.buffer);
            match result {
                Poll::Pending => {}
                Poll::Ready(Err(error))
                    if error.kind() == io::ErrorKind::InvalidData
                        || gnunet_native::network::isolated_datagram_receive_error(&error) =>
                {
                    let errors = &mut self.report.datagram_errors[index];
                    errors.count = errors.count.saturating_add(1);
                    if errors.first.is_none() {
                        errors.first = Some(error);
                    }
                    self.listener_cursor = (index + 1) % 2;
                    observer(Event::DatagramRejected(index));
                    return Poll::Ready(Progress::Activity);
                }
                Poll::Ready(Err(error)) => {
                    self.listeners[index] = None;
                    self.report.listener_errors[index] = Some(error);
                    self.listener_cursor = (index + 1) % 2;
                    observer(Event::ListenerLost(index));
                    return Poll::Ready(Progress::Activity);
                }
                Poll::Ready(Ok((bytes, reply_path))) => {
                    // Capture native hard before source sampling or name work.
                    let started = Instant::now();
                    let hard = started.checked_add(self.limits.request_lifetime);
                    let filled = &self.buffer[..bytes];
                    let id = filled.get(..2).and_then(|bytes| bytes.try_into().ok());
                    self.serial = match self.serial.checked_add(1) {
                        Some(serial) => serial,
                        None => {
                            self.begin_close();
                            return Poll::Ready(Progress::Activity);
                        }
                    };
                    let mut request_report = RequestReport {
                        serial: self.serial,
                        listener: index,
                        peer: reply_path.peer(),
                        id,
                        route: None,
                        gns_records: None,
                        skipped_records: 0,
                        packed: None,
                        lookup: None,
                        gns_connect_error: None,
                        gns_connect_failures: 0,
                        identity_connect_error: None,
                        identity_connect_failures: 0,
                        dns_admitted: false,
                        dns_cancelled: false,
                        dns_stopped: false,
                        dns_stop: None,
                        dns_rejected: 0,
                        dns_io: None,
                        dns_cancel_error: None,
                        vpn: Vec::new(),
                        reply_bytes: 0,
                        sent_bytes: None,
                        error: None,
                    };
                    let admitted = (|| {
                        if filled.len() > self.limits.packet.maximum_packet_bytes {
                            return Err(RequestError::Protocol(Fault::TooLarge));
                        }
                        let hard = hard.ok_or(RequestError::Protocol(Fault::Overflow))?;
                        if Instant::now() >= hard {
                            return Err(RequestError::Stopped(StopReason::NativeDeadline));
                        }
                        let sample = self
                            .routes
                            .ports
                            .clock
                            .sample()
                            .map_err(RequestError::Protocol)?;
                        let micros = duration_micros(self.limits.request_lifetime)
                            .map_err(RequestError::Protocol)?;
                        let until = sample
                            .now
                            .as_micros()
                            .checked_add(micros)
                            .filter(|until| *until != u64::MAX)
                            .ok_or(RequestError::Protocol(Fault::Overflow))?;
                        if Instant::now() >= hard {
                            return Err(RequestError::Stopped(StopReason::NativeDeadline));
                        }
                        let mut bytes = Vec::new();
                        bytes
                            .try_reserve_exact(filled.len())
                            .map_err(|_| RequestError::Protocol(Fault::Capacity))?;
                        bytes.extend_from_slice(filled);
                        Ok((bytes, until, hard))
                    })();
                    self.listener_cursor = (index + 1) % 2;
                    self.report.received = self.report.received.saturating_add(1);
                    let failed = match admitted {
                        Err(error) => {
                            request_report.error = Some(error);
                            Some(request_report)
                        }
                        Ok((bytes, until, hard)) => match self.tasks.reserve_entry() {
                            Ok(entry) => {
                                let cancel = Rc::new(Cell::new(None));
                                let future = request::run(
                                    bytes,
                                    self.routes.clone(),
                                    self.limits,
                                    until,
                                    hard,
                                    cancel.clone(),
                                    request_report,
                                );
                                entry.insert(Task::new(hard, cancel, reply_path, future));
                                None
                            }
                            Err(error) => {
                                request_report.error = Some(RequestError::Protocol(error));
                                Some(request_report)
                            }
                        },
                    };
                    if let Some(report) = failed {
                        self.finish(report, observer);
                    } else {
                        self.report.active = self.tasks.len();
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Ready(Progress::Activity);
                }
            }
        }
        Poll::Pending
    }
}
fn has_diagnostics(report: &RequestReport) -> bool {
    report.error.is_some()
        || report.gns_connect_error.is_some()
        || report.identity_connect_error.is_some()
        || report.dns_io.is_some()
        || report.dns_cancel_error.is_some()
        || report.lookup.as_ref().is_some_and(|facts| {
            facts.gns_cancel_error.is_some() || facts.identity_cancel_error.is_some()
        })
        || report.vpn.iter().any(|facts| {
            facts.loss.is_some()
                || facts.connect_error.is_some()
                || facts.close_error.is_some()
                || matches!(&facts.cancel, Some(Err(_)))
        })
}
fn bind(requested: SocketAddr) -> (Option<Listener>, Binding) {
    match Listener::bind(requested) {
        Ok((socket, actual)) => (
            Some(socket),
            Binding {
                requested,
                local: Some(actual),
                error: None,
            },
        ),
        Err(error) => (
            None,
            Binding {
                requested,
                local: None,
                error: Some(error),
            },
        ),
    }
}
