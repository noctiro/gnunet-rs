//! Shared CLIENT/reactor steps and one earliest original absolute deadline.
use super::{Client, Mode, RequestAlarm};
use crate::{
    Command, Epoch, Error, Kind, LossCause, Observation, Outcome, Progress, Reason, RecordPhase,
    Submission, ipc::Response,
};
use gnunet_client_host::channel::ConnectionStep;
use gnunet_service_runtime::{
    clock::Deadline,
    framing::{ReadStep, ReceiveLayout, ReceiveStorage},
};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::message_type;
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::Instant;

const RECORD_STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[ReceiveLayout {
    message_type: message_type::PEERSTORE_RECORD,
    headroom: 0,
}]);

impl<'a> Client<'a> {
    fn release_input(&mut self) -> Result<(), Error> {
        if !self
            .channel
            .framing_mut()
            .ok_or(ProtocolError::NotReady)?
            .release_frame()
        {
            return Err(ProtocolError::Stale.into());
        }
        Ok(())
    }
    fn dispatch(&mut self, epoch: Epoch<'a>, now: u64) -> Result<Progress<'a>, Error> {
        let input = self
            .channel
            .framing()
            .and_then(|frame| frame.frame())
            .ok_or(ProtocolError::NotReady)?;
        let response = match Response::decode(input) {
            Ok(response) => response,
            Err(ProtocolError::Unsupported) => {
                self.release_input()?;
                return Ok(Progress::Ignored(epoch));
            }
            Err(error) => return self.retire_event(LossCause::Protocol(error), true),
        };
        let rid = match response {
            Response::Record(envelope) => Some(envelope.rid),
            Response::StoreResult { rid, .. } | Response::IterateEnd { rid, .. } => Some(rid),
            Response::MonitorSync => None,
        };
        let original = if self.mode == Mode::Monitor {
            self.operations.only()
        } else {
            rid.and_then(|rid| self.operations.for_rid(rid))
        };
        let Some((slot, state)) = original.filter(|(_, state)| state.epoch() == Some(epoch)) else {
            self.release_input()?;
            return Ok(Progress::Ignored(epoch));
        };
        if !state.live() {
            self.release_input()?;
            return Ok(Progress::Ignored(epoch));
        }
        if !state.started() {
            return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
        }
        let operation = state.operation;
        let kind = state.kind();
        match response {
            Response::Record(envelope) => {
                if kind == Kind::Store
                    || (kind == Kind::Monitor && envelope.rid != 0)
                    || state.credit == 0
                {
                    return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
                }
                if !state.start.filter()?.matches(envelope.record) {
                    return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
                }
                let phase = if kind == Kind::Iteration {
                    RecordPhase::Iteration
                } else if state.synced {
                    RecordPhase::Live
                } else {
                    RecordPhase::Initial
                };
                let wire_bytes = input.len();
                // Transfer suitable receive storage after validation and before charging credit.
                let frame = match self
                    .channel
                    .framing_mut()
                    .ok_or(ProtocolError::NotReady)?
                    .try_take_frame(wire_bytes)
                {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return Err(ProtocolError::Stale.into()),
                    Err(ProtocolError::Capacity) => return Ok(Progress::Capacity(epoch)),
                    Err(error) => return Err(error.into()),
                };
                self.operations.change(slot, |state| {
                    state.credit -= 1;
                    Ok(())
                })?;
                Ok(Progress::Record(Observation {
                    epoch,
                    operation,
                    phase,
                    frame,
                }))
            }
            Response::StoreResult { result, .. } => {
                if self.mode != Mode::Requests || kind != Kind::Store {
                    return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
                }
                self.release_input()?;
                self.complete(slot, Outcome::StoreResult(result), now)?;
                self.next_event().ok_or_else(|| ProtocolError::Stale.into())
            }
            Response::IterateEnd { result, .. } => {
                if self.mode != Mode::Requests || kind != Kind::Iteration {
                    return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
                }
                self.release_input()?;
                // An already arriving END can race a caller's newly queued NEXT.
                // Remove only wholly unwritten originals; any actual partial
                // suffix retains this debt slot and its finite physical bound.
                self.remove_unwritten(slot)?;
                self.complete(slot, Outcome::IterationEnd(result), now)?;
                self.next_event().ok_or_else(|| ProtocolError::Stale.into())
            }
            Response::MonitorSync => {
                if self.mode != Mode::Monitor || kind != Kind::Monitor || state.synced {
                    return self.retire_event(LossCause::Protocol(ProtocolError::Malformed), true);
                }
                self.operations.change(slot, |state| {
                    state.synced = true;
                    Ok(())
                })?;
                self.release_input()?;
                Ok(Progress::Sync { epoch, operation })
            }
        }
    }
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        epoch: Epoch<'a>,
        now: u64,
    ) -> Poll<Result<Progress<'a>, Error>> {
        let result = self
            .channel
            .framing_mut()
            .ok_or(ProtocolError::NotReady)?
            .poll_write(cx);
        let progress = match result {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                return Poll::Ready(self.retire_event(LossCause::Io(error), true));
            }
            Poll::Ready(Ok(progress)) => progress,
        };
        let original = progress.origin;
        if original.epoch != epoch {
            return Poll::Ready(self.retire_event(LossCause::Protocol(ProtocolError::Stale), true));
        }
        let (slot, _) = self.locate(original.operation)?;
        self.read_first = true;
        if !progress.complete {
            if original.command == Command::Start {
                self.operations.change(slot, |state| {
                    state.expose_start(epoch);
                    Ok(())
                })?;
            }
            return Poll::Ready(Ok(Progress::Activity {
                epoch,
                read_bytes: 0,
                written_bytes: progress.bytes,
            }));
        }
        let kind = self.operations.change(slot, |state| {
            state.finish_write(original.command, epoch)?;
            Ok(state.kind())
        })?;
        if original.command == Command::Stop {
            let reason = self.state(slot)?.reason().ok_or(ProtocolError::Stale)?;
            self.complete(
                slot,
                Outcome::Local {
                    reason,
                    submission: Submission::StopSubmitted,
                },
                now,
            )?;
        }
        if original.command == Command::Start && kind == Kind::Store {
            self.release_start(slot);
        }
        if let Some(state) = self.operations.get(slot) {
            if state.completed() && !state.has_write() {
                self.remove(slot);
            } else if kind == Kind::Store
                && !state.has_write()
                && let Some(reason) = state.reason()
            {
                let submission = state.submission();
                self.complete(slot, Outcome::Local { reason, submission }, now)?;
            }
        }
        Poll::Ready(Ok(Progress::Written {
            epoch,
            operation: original.operation,
            write: original.write,
            command: original.command,
        }))
    }
    fn read(
        &mut self,
        cx: &mut Context<'_>,
        epoch: Epoch<'a>,
        now: u64,
    ) -> Poll<Result<Progress<'a>, Error>> {
        match self
            .channel
            .framing_mut()
            .ok_or(ProtocolError::NotReady)?
            .poll_read(cx)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(self.retire_event(LossCause::Io(error), true)),
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(self.retire_event(LossCause::Eof, true)),
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                self.read_first = false;
                if complete {
                    Poll::Ready(self.dispatch(epoch, now))
                } else {
                    Poll::Ready(Ok(Progress::Activity {
                        epoch,
                        read_bytes: bytes,
                        written_bytes: 0,
                    }))
                }
            }
        }
    }
    fn expire(&mut self, now: u64) -> Result<Option<Progress<'a>>, Error> {
        if let Some((at, slot)) = self.operations.next_deadline()
            && at <= now
        {
            if !self.state(slot)?.live() {
                return self.retire_event(LossCause::Deadline, true).map(Some);
            }
            self.retire_operation(slot, Reason::Deadline, now)?;
            return Ok(self.next_event());
        }
        Ok(None)
    }
    fn poll_alarm(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ProtocolError>> {
        let Some(target) = self.next_deadline() else {
            self.alarm = None;
            return Poll::Pending;
        };
        if self
            .alarm
            .as_ref()
            .is_none_or(|alarm| alarm.target != target)
        {
            self.alarm = Some(Box::new(RequestAlarm {
                target,
                deadline: Deadline::at(
                    self.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(target),
                )?,
            }));
        }
        let alarm = self.alarm.as_mut().ok_or(ProtocolError::NotReady)?;
        match Pin::new(&mut alarm.deadline).poll(cx) {
            Poll::Ready(result) => {
                self.alarm = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        deadline: Option<Instant>,
        receive: bool,
    ) -> Poll<Result<Progress<'a>, Error>> {
        if let Some(event) = self.next_event() {
            return Poll::Ready(Ok(event));
        }
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if let Some(error) = self.clock_fault {
            return Poll::Ready(Err(error.into()));
        }
        if self.port_blocked {
            return Poll::Ready(Err(ProtocolError::Unavailable.into()));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        match self.channel.poll_clock(cx) {
            // The canonical clock can stay pending while it stabilizes. Keep
            // this borrow's original native observation target registered on
            // the same Channel; it does not cancel or renew any operation.
            Poll::Pending => {
                return self
                    .channel
                    .poll_wait(cx, deadline)
                    .map_ok(|()| Progress::WaitDeadline);
            }
            Poll::Ready(Err(error)) => {
                return Poll::Ready(self.refuse_ports(error));
            }
            Poll::Ready(Ok(())) => {}
        }
        let now = match self.now() {
            Ok(now) => now,
            Err(error) => return Poll::Ready(self.refuse_clock(error).map(Into::into)),
        };
        if let Some(progress) = self.expire(now)? {
            return Poll::Ready(Ok(progress));
        }
        match self.poll_alarm(cx) {
            Poll::Ready(Err(error)) => {
                return Poll::Ready(self.refuse_clock(error).map(Into::into));
            }
            Poll::Ready(Ok(())) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Pending => {}
        }
        if self.channel.framing().is_none() {
            match self
                .channel
                .poll_connect_with_receive_storage(cx, RECORD_STORAGE)
            {
                Poll::Pending => {
                    return self
                        .channel
                        .poll_wait(cx, deadline)
                        .map_ok(|()| Progress::WaitDeadline);
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(self.refuse_ports(error));
                }
                Poll::Ready(Ok(ConnectionStep::Attached)) => {
                    let epoch = match self.scope.epoch() {
                        Ok(epoch) => epoch,
                        Err(error) => {
                            self.channel.detach();
                            return Poll::Ready(Err(error.into()));
                        }
                    };
                    self.epoch = Some(epoch);
                    return Poll::Ready(Ok(Progress::Connected(epoch)));
                }
                Poll::Ready(Ok(ConnectionStep::Retry { error, retry_after })) => {
                    return Poll::Ready(Ok(Progress::ConnectRetry { error, retry_after }));
                }
                Poll::Ready(Ok(ConnectionStep::Unavailable(error))) => {
                    return Poll::Ready(Ok(Progress::Unavailable(error)));
                }
            }
        }
        let epoch = self.epoch.ok_or(ProtocolError::NotReady)?;
        if receive
            && self
                .channel
                .framing()
                .is_some_and(|frame| frame.frame().is_some())
        {
            return Poll::Ready(self.dispatch(epoch, now));
        }
        if let Err(error) = self.prepare() {
            return Poll::Ready(match error {
                Error::Protocol(reason) => self.retire_event(LossCause::Resource(reason), true),
                other => self.refuse_ports(other),
            });
        }
        let read_first = receive && self.read_first;
        if read_first && let Poll::Ready(progress) = self.read(cx, epoch, now) {
            return Poll::Ready(progress);
        }
        if let Poll::Ready(progress) = self.write(cx, epoch, now) {
            return Poll::Ready(progress);
        }
        if receive
            && !read_first
            && let Poll::Ready(progress) = self.read(cx, epoch, now)
        {
            return Poll::Ready(progress);
        }
        self.channel
            .poll_wait(cx, deadline)
            .map_ok(|()| Progress::WaitDeadline)
    }
    /// Drive one bounded real action. Dropped futures retain original native
    /// attempts, RX/TX suffixes, finite absolute deadlines and source retry timers.
    pub async fn drive(&mut self, deadline: Option<Instant>) -> Result<Progress<'a>, Error> {
        self.drive_with_receive(deadline, true).await
    }

    /// Drive existing writes, deadlines and native retirement without reading
    /// or dispatching a frame. Use while downstream holds one receive record.
    /// STOP and other original writes can drain independently of receive credit.
    pub async fn drive_writes(&mut self, deadline: Option<Instant>) -> Result<Progress<'a>, Error> {
        self.drive_with_receive(deadline, false).await
    }

    async fn drive_with_receive(
        &mut self,
        deadline: Option<Instant>,
        receive: bool,
    ) -> Result<Progress<'a>, Error> {
        poll_fn(|cx| {
            if self.yield_due { self.yield_due = false; cx.waker().wake_by_ref(); return Poll::Pending; }
            let progress = self.poll_step(cx, deadline, receive);
            if matches!(&progress, Poll::Ready(Ok(event)) if !matches!(event, Progress::Closed | Progress::WaitDeadline | Progress::Capacity(_))) { self.yield_due = true; }
            progress
        }).await
    }
}
