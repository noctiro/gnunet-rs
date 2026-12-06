use crate::{ClientReport, Error, Limits, Sources, generate};
use gnunet_secretsharing_decrypt_host as decrypt;
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::{Class, Framed, ReadStep},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{Frame, message_type as mt, secretsharing as ipc};
use std::{
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    mem::size_of,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
pub(crate) type Origin = u64;
pub(crate) type Session = dyn Future<Output = Box<ClientReport>>;
pub(crate) struct Control {
    reason: Cell<Option<Fault>>,
}
impl Control {
    pub fn new() -> Self {
        Self {
            reason: Cell::new(None),
        }
    }
    pub fn cancel(&self, reason: Fault) {
        if self.reason.get().is_none() {
            self.reason.set(Some(reason));
        }
    }
    pub fn reason(&self) -> Option<Fault> {
        self.reason.get()
    }
}
pub(crate) struct Registry {
    operations: Cell<usize>,
    bytes: Cell<usize>,
    idle_storage_limit: usize,
    failed: Cell<bool>,
    limits: Limits,
    waiter: RefCell<Option<Waker>>,
}
impl Registry {
    pub fn new(limits: Limits, fixed: usize) -> Result<Self, Error> {
        let idle_storage_limit = limits
            .total_retained_bytes
            .checked_sub(limits.operation_bytes)
            .ok_or(Fault::Capacity)?;
        if fixed > idle_storage_limit {
            return Err(Fault::Capacity.into());
        }
        Ok(Self {
            operations: Cell::new(0),
            bytes: Cell::new(fixed),
            idle_storage_limit,
            failed: Cell::new(false),
            limits,
            waiter: RefCell::new(None),
        })
    }
    pub fn healthy(&self) -> bool {
        !self.failed.get()
    }
    pub fn pending(&self) -> usize {
        self.operations.get()
    }
    pub fn wait(&self, cx: &Context<'_>) {
        let replacement = cx.waker().clone();
        let old = self.waiter.borrow_mut().replace(replacement);
        drop(old);
    }
    fn wake(&self) {
        let wake = self.waiter.borrow_mut().take();
        if let Some(wake) = wake {
            wake.wake();
        }
    }
    pub fn storage(self: &Rc<Self>, bytes: usize) -> Result<Storage, Error> {
        let total = self.bytes.get().checked_add(bytes).ok_or(Fault::Overflow)?;
        if !self.healthy() {
            return Err(Fault::NotReady.into());
        }
        // Keep one operation possible even when all admitted clients are idle
        // or queued. An active operation already accounts for that reservation.
        let limit = if self.pending() == 0 {
            self.idle_storage_limit
        } else {
            self.limits.total_retained_bytes
        };
        if total > limit {
            return Err(Fault::Capacity.into());
        }
        self.bytes.set(total);
        Ok(Storage {
            registry: self.clone(),
            bytes,
        })
    }
    fn permit(self: &Rc<Self>) -> Result<Permit, Error> {
        if !self.healthy() {
            return Err(Fault::NotReady.into());
        }
        let count = self
            .operations
            .get()
            .checked_add(1)
            .ok_or(Fault::Overflow)?;
        let bytes = self
            .bytes
            .get()
            .checked_add(self.limits.operation_bytes)
            .ok_or(Fault::Overflow)?;
        if count > self.limits.operations || bytes > self.limits.total_retained_bytes {
            return Err(Fault::WouldBlock.into());
        }
        self.operations.set(count);
        self.bytes.set(bytes);
        Ok(Permit {
            registry: self.clone(),
        })
    }
}
pub(crate) struct Storage {
    registry: Rc<Registry>,
    bytes: usize,
}
impl Drop for Storage {
    fn drop(&mut self) {
        if let Some(bytes) = self.registry.bytes.get().checked_sub(self.bytes) {
            self.registry.bytes.set(bytes);
        } else {
            self.registry.failed.set(true);
        }
        self.registry.wake();
    }
}
struct Permit {
    registry: Rc<Registry>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        match (
            self.registry.operations.get().checked_sub(1),
            self.registry
                .bytes
                .get()
                .checked_sub(self.registry.limits.operation_bytes),
        ) {
            (Some(count), Some(bytes)) => {
                self.registry.operations.set(count);
                self.registry.bytes.set(bytes);
            }
            _ => self.registry.failed.set(true),
        }
        self.registry.wake();
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Targets {
    pub canonical: u64,
    pub hard: Instant,
}
impl Targets {
    pub fn new(clock: &dyn RuntimeClock, life: Duration) -> Result<Self, Error> {
        let native = Instant::now();
        let hard = native.checked_add(life).ok_or(Fault::Overflow)?;
        let now = clock.sample()?.now.as_micros();
        if life.is_zero() || Instant::now() >= hard {
            return Err(Fault::Deadline.into());
        }
        let canonical = now
            .checked_add(u64::try_from(life.as_micros()).map_err(|_| Fault::Overflow)?)
            .filter(|v| *v != u64::MAX)
            .ok_or(Fault::Overflow)?;
        Ok(Self { canonical, hard })
    }
    fn capped(self, parent: Self) -> Self {
        Self {
            canonical: self.canonical.min(parent.canonical),
            hard: self.hard.min(parent.hard),
        }
    }
    pub(crate) fn native(self) -> Result<(), Error> {
        if Instant::now() >= self.hard {
            Err(Fault::Deadline.into())
        } else {
            Ok(())
        }
    }
    pub(crate) fn check(self, clock: &dyn RuntimeClock) -> Result<(), Error> {
        self.native()?;
        let now = clock.sample()?.now.as_micros();
        self.native()?;
        if now >= self.canonical {
            return Err(Fault::Deadline.into());
        }
        Ok(())
    }
    pub(crate) fn deadline(self, clock: &dyn RuntimeClock, deadline: u64) -> Result<Self, Error> {
        let native = Instant::now();
        let now = clock.sample()?.now.as_micros();
        let canonical = self.canonical.min(deadline);
        let remaining = canonical
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or(Fault::Deadline)?;
        // FOREVER/raw far-future requests are still limited by the finite
        // original service admission target, without overflowing a needless
        // intermediate native timestamp or extending that original hard.
        let native_budget = self
            .hard
            .checked_duration_since(native)
            .ok_or(Fault::Deadline)?;
        let remaining = Duration::from_micros(remaining);
        let hard = if remaining >= native_budget {
            self.hard
        } else {
            native.checked_add(remaining).ok_or(Fault::Overflow)?
        };
        let value = Self { canonical, hard };
        value.check(clock)?;
        Ok(value)
    }
    fn bounds(self) -> Result<decrypt::Bounds, Error> {
        Ok(decrypt::Bounds::from_targets(
            gnunet_types::AbsoluteTime::from_micros(self.canonical),
            self.hard.into(),
        )
        .map_err(gnunet_client_host::ConnectError::from)?)
    }
}
struct Alarm {
    targets: Targets,
    logical: Pin<Box<Deadline>>,
    native: Pin<Box<tokio::time::Sleep>>,
}
impl Alarm {
    fn new(targets: Targets, clock: Arc<dyn RuntimeClock>) -> Result<Self, Error> {
        Ok(Self {
            targets,
            logical: Box::pin(Deadline::at(
                clock,
                gnunet_types::AbsoluteTime::from_micros(targets.canonical),
            )?),
            native: Box::pin(tokio::time::sleep_until(targets.hard.into())),
        })
    }
    fn poll(&mut self, cx: &mut Context<'_>, clock: &dyn RuntimeClock) -> Result<(), Error> {
        self.targets.native()?;
        if self.native.as_mut().poll(cx).is_ready() {
            return Err(Fault::Deadline.into());
        }
        self.targets.check(clock)?;
        match self.logical.as_mut().poll(cx) {
            Poll::Pending => Ok(()),
            Poll::Ready(Ok(())) => Err(Fault::Deadline.into()),
            Poll::Ready(Err(error)) => Err(error.into()),
        }
    }
}
pub(crate) struct Admission {
    pub whole: Targets,
    pub first: Targets,
}
impl Admission {
    pub fn new(clock: &dyn RuntimeClock, limits: Limits) -> Result<Self, Error> {
        let whole = Targets::new(clock, limits.operation)?;
        let first = Targets::new(clock, limits.first_input)?.capped(whole);
        Ok(Self { whole, first })
    }
}
enum Request {
    Decrypt(decrypt::Prepared),
    Generate(generate::Request),
}
struct Io {
    io: Framed<Origin>,
    sources: Rc<Sources>,
    limits: Limits,
    registry: Rc<Registry>,
    control: Rc<Control>,
    report: Box<ClientReport>,
    request: Option<Request>,
    whole: Alarm,
    first: Option<Alarm>,
    partial: Option<Alarm>,
    output: Option<Alarm>,
    active: bool,
    turn: bool,
    finished: bool,
    tolerant: bool,
}
enum Input {
    Activity,
    Complete,
}
impl Io {
    fn new(
        io: Framed<Origin>,
        sources: Rc<Sources>,
        limits: Limits,
        registry: Rc<Registry>,
        control: Rc<Control>,
        tolerant: bool,
        admission: Admission,
    ) -> Result<Self, Error> {
        let clock = sources.clock().clone();
        let whole = Alarm::new(admission.whole, clock.clone())?;
        let first = Some(Alarm::new(admission.first, clock)?);
        Ok(Self {
            io,
            sources,
            limits,
            registry,
            control,
            report: Box::new(ClientReport::default()),
            request: None,
            whole,
            first,
            partial: None,
            output: None,
            active: false,
            turn: false,
            finished: false,
            tolerant,
        })
    }
    fn guard(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        if let Some(reason) = self.control.reason() {
            return Err(reason.into());
        }
        if !self.registry.healthy() {
            return Err(Fault::NotReady.into());
        }
        let clock = self.sources.clock().as_ref();
        self.whole.poll(cx, clock)?;
        for alarm in self
            .first
            .iter_mut()
            .chain(self.partial.iter_mut())
            .chain(self.output.iter_mut())
        {
            alarm.poll(cx, clock)?;
        }
        Ok(())
    }
    fn storage_bound(&self) -> Result<(), Error> {
        let maximum = self
            .limits
            .frame_bytes
            .checked_mul(8)
            .ok_or(Fault::Overflow)?;
        if self.io.storage_commitment_bytes()? > maximum {
            return Err(Fault::Capacity.into());
        }
        Ok(())
    }
    fn read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Input, Error>> {
        self.guard(cx)?;
        if self.io.frame().is_some() {
            if self.active {
                return Poll::Ready(Err(Error::DuplicateRequest));
            }
            return Poll::Ready(Ok(Input::Complete));
        }
        let candidate = if self.partial.is_none() {
            Some(
                Targets::new(self.sources.clock().as_ref(), self.limits.partial_input)?
                    .capped(self.whole.targets),
            )
        } else {
            None
        };
        // A provider sample above cannot renew an already existing input bound.
        self.guard(cx)?;
        match self.io.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(Err(Error::Eof)),
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                self.report.bytes.0 = self
                    .report
                    .bytes
                    .0
                    .checked_add(u64::try_from(bytes).map_err(|_| Fault::Overflow)?)
                    .ok_or(Fault::Overflow)?;
                self.storage_bound()?;
                if self.active && bytes != 0 {
                    return Poll::Ready(Err(Error::DuplicateRequest));
                }
                if let Some(targets) = candidate
                    && bytes != 0
                {
                    self.partial = Some(Alarm::new(targets, self.sources.clock().clone())?);
                }
                self.guard(cx)?;
                if complete {
                    self.partial = None;
                    self.report.input_complete = true;
                    Poll::Ready(Ok(Input::Complete))
                } else {
                    Poll::Ready(Ok(Input::Activity))
                }
            }
        }
    }
    fn prepare(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        self.guard(cx)?;
        let frame = Frame::decode(self.io.frame().ok_or(Fault::NotReady)?)?;
        let (request, deadline) = match frame.header().message_type() {
            mt::SECRETSHARING_CLIENT_GENERATE => {
                let ipc::Request::Generate(raw) = ipc::Request::decode(frame)? else {
                    return Err(Fault::Conflict.into());
                };
                self.report.generating = true;
                let deadline = raw.deadline;
                let request = generate::Request::new(raw, self.limits, self.sources.peer())?;
                if !self.io.release_frame() {
                    return Err(Fault::Conflict.into());
                }
                (Request::Generate(request), deadline)
            }
            mt::SECRETSHARING_CLIENT_DECRYPT => {
                let frame = self
                    .io
                    .try_take_frame(self.limits.frame_bytes)?
                    .ok_or(Fault::NotReady)?;
                let request = decrypt::Request::from_owned_frame(
                    frame,
                    self.limits.index_order,
                    self.limits.decrypt,
                )?;
                let deadline = request.deadline();
                (Request::Decrypt(self.sources.bind(request)?), deadline)
            }
            _ if self.tolerant => {
                if !self.io.release_frame() {
                    return Err(Fault::Conflict.into());
                }
                self.partial = None;
                return Ok(false);
            }
            _ => return Err(Fault::Unsupported.into()),
        };
        // The typed request owns its input and the read cursor is free to
        // observe EOF while waiting for an operation permit.
        let target = self
            .whole
            .targets
            .deadline(self.sources.clock().as_ref(), deadline)?;
        self.whole = Alarm::new(target, self.sources.clock().clone())?;
        self.first = None;
        self.partial = None;
        self.guard(cx)?;
        self.report.requests = 1;
        self.active = true;
        self.request = Some(request);
        Ok(true)
    }
    fn claim(&mut self, cx: &mut Context<'_>) -> Result<Option<(Request, Permit)>, Error> {
        self.guard(cx)?;
        let permit = match self.registry.permit() {
            Ok(permit) => permit,
            Err(Error::Protocol(Fault::WouldBlock)) => {
                self.registry.wait(cx);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let request = self.request.take().ok_or(Fault::NotReady)?;
        self.report.operation_admitted = true;
        Ok(Some((request, permit)))
    }
    fn result(&mut self, outcome: decrypt::Outcome, cx: &mut Context<'_>) -> Result<(), Error> {
        self.guard(cx)?;
        let mut frame = Zeroizing::new([0u8; ipc::DECRYPT_DONE_LEN]);
        outcome.encode_response(frame.as_mut())?;
        self.response(frame.as_ref(), cx)
    }
    fn generated(
        &mut self,
        generated: generate::Generated,
        cx: &mut Context<'_>,
    ) -> Result<(), Error> {
        self.guard(cx)?;
        self.response(generated.bytes(), cx)
    }
    fn response(&mut self, frame: &[u8], cx: &mut Context<'_>) -> Result<(), Error> {
        let target = Targets::new(self.sources.clock().as_ref(), self.limits.output)?
            .capped(self.whole.targets);
        self.output = Some(Alarm::new(target, self.sources.clock().clone())?);
        self.guard(cx)?;
        self.io.enqueue_copy(frame, 1, Class::Ordinary)?;
        self.report.response = (frame.len(), 0);
        self.storage_bound()?;
        Ok(())
    }
    fn work<T>(
        &mut self,
        cx: &mut Context<'_>,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<Result<Option<T>, Error>>,
    ) -> Poll<Result<T, Error>> {
        self.guard(cx)?;
        self.turn = !self.turn;
        for class in 0..2 {
            if (class == 0) == self.turn {
                match self.read(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            } else {
                self.guard(cx)?;
                match poll(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(Some(done))) => {
                        self.guard(cx)?;
                        return Poll::Ready(Ok(done));
                    }
                    Poll::Ready(Ok(None)) => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
        }
        Poll::Pending
    }
    fn write(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, Error>> {
        self.guard(cx)?;
        match self.io.poll_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(progress)) => {
                if progress.origin != 1 {
                    return Poll::Ready(Err(Fault::StaleGeneration.into()));
                }
                self.report.bytes.1 = self
                    .report
                    .bytes
                    .1
                    .checked_add(u64::try_from(progress.bytes).map_err(|_| Fault::Overflow)?)
                    .ok_or(Fault::Overflow)?;
                self.report.response.1 = self
                    .report
                    .response
                    .1
                    .checked_add(progress.bytes)
                    .ok_or(Fault::Overflow)?;
                if self.report.response.0 == 0
                    || self.report.response.1 > self.report.response.0
                    || progress.complete != (self.report.response.1 == self.report.response.0)
                {
                    return Poll::Ready(Err(Fault::Conflict.into()));
                }
                if progress.complete {
                    self.report.results_written = 1;
                }
                // Apply the actual prefix/whole fact before any later clock
                // refusal; keep a late/error result distinct from zero write.
                self.guard(cx)?;
                if progress.complete {
                    self.output = None;
                }
                Poll::Ready(Ok(progress.complete))
            }
        }
    }
    fn retire(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.io.retire();
        // A merely quota-queued private Request is also explicitly erased on
        // retirement, before diagnostics or user callbacks may block.
        self.request = None;
        self.report.physical_closed = true;
        self.report.output_retired =
            self.report.response.0 != 0 && self.report.results_written == 0;
    }
}
impl Drop for Io {
    fn drop(&mut self) {
        self.retire();
    }
}
struct Inputs {
    io: Io,
    spare: Box<ClientReport>,
}
pub(crate) fn session(
    io: Framed<Origin>,
    sources: Rc<Sources>,
    limits: Limits,
    registry: Rc<Registry>,
    control: Rc<Control>,
    tolerant: bool,
    admission: Admission,
) -> Result<impl Future<Output = Box<ClientReport>>, Error> {
    let input = Inputs {
        io: Io::new(io, sources, limits, registry, control, tolerant, admission)?,
        spare: Box::new(ClientReport::default()),
    };
    Ok(async move {
        let Inputs { mut io, spare } = input;
        let mut owner = None;
        let mut generator = None;
        let mut permit = None;
        let result = async {
            let request = poll_fn(|cx| {
                io.guard(cx)?;
                if io.request.is_none() && io.io.frame().is_some() && !io.prepare(cx)? {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if io.request.is_some()
                    && let Some((request, admitted)) = io.claim(cx)?
                {
                    permit = Some(admitted);
                    return Poll::Ready(Ok::<_, Error>(request));
                }
                match io.read(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            })
            .await?;
            io.whole.targets.check(io.sources.clock().as_ref())?;
            match request {
                Request::Decrypt(request) => {
                    owner = Some(decrypt::Decrypt::new(
                        request,
                        io.limits.decrypt,
                        io.whole.targets.bounds()?,
                    )?);
                    io.report.owner_started = true;
                    let done = poll_fn(|cx| {
                        io.work(cx, |cx| {
                            match owner.as_mut().ok_or(Fault::NotReady)?.poll_progress(cx) {
                                Poll::Pending => Poll::Pending,
                                Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
                                Poll::Ready(Ok(decrypt::Progress::Done(done))) => {
                                    Poll::Ready(Ok(Some(done)))
                                }
                                Poll::Ready(Ok(_)) => Poll::Ready(Ok(None)),
                            }
                        })
                    })
                    .await?;
                    let facts = owner
                        .as_mut()
                        .ok_or(Fault::NotReady)?
                        .take_report()
                        .ok_or(Fault::NotReady)?;
                    let healthy = facts.conclusion == Some(done.conclusion());
                    io.report.decrypt = Some(facts);
                    drop(owner.take());
                    if !healthy {
                        io.report.undrained = io.report.undrained.saturating_add(1);
                        return Err(Fault::NotReady.into());
                    }
                    let mut done = Some(done);
                    poll_fn(|cx| Poll::Ready(io.result(done.take().ok_or(Fault::NotReady)?, cx)))
                        .await?;
                }
                Request::Generate(request) => {
                    generator = Some(generate::Singleton::new(
                        io.sources.clock().clone(),
                        request,
                        io.limits,
                        io.whole.targets,
                    )?);
                    io.report.owner_started = true;
                    let done = poll_fn(|cx| {
                        io.work(cx, |cx| generator.as_mut().ok_or(Fault::NotReady)?.poll(cx))
                    })
                    .await?;
                    io.report.generate = Some(generator.take().ok_or(Fault::NotReady)?.close());
                    let mut done = Some(done);
                    poll_fn(|cx| {
                        Poll::Ready(io.generated(done.take().ok_or(Fault::NotReady)?, cx))
                    })
                    .await?;
                }
            }
            poll_fn(|cx| {
                io.guard(cx)?;
                io.turn = !io.turn;
                for class in 0..2 {
                    if (class == 0) == io.turn {
                        match io.read(cx) {
                            Poll::Pending => {}
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(_)) => {
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                        }
                    } else {
                        match io.write(cx) {
                            Poll::Pending => {}
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(true)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(false)) => {
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                        }
                    }
                }
                Poll::Pending
            })
            .await
        }
        .await;
        // First physically fence this original IPC, then retire each actual
        // dependency and erase mathematical work. No further provider sample.
        io.retire();
        if let Some(native) = &mut owner {
            if let Some(report) = native.close() {
                io.report.decrypt = Some(report);
            } else {
                io.report.undrained = io.report.undrained.saturating_add(1);
                io.report
                    .cleanup
                    .get_or_insert_with(|| Fault::NotReady.into());
            }
        }
        if let Some(native) = generator.take() {
            io.report.generate = Some(native.close());
        }
        io.report.mathematical_done = io
            .report
            .decrypt
            .as_ref()
            .is_some_and(|facts| facts.conclusion == Some(decrypt::Conclusion::Decrypted))
            || io
                .report
                .generate
                .as_ref()
                .is_some_and(|facts| facts.completed);
        drop(owner.take());
        drop(permit);
        if let Err(error) = result {
            io.report.primary.get_or_insert(error);
        }
        // Move the report preallocated before any socket/math IO. Io Drop has
        // already been made idempotent, so no allocation follows retirement.
        std::mem::replace(&mut io.report, spare)
    })
}
pub(crate) fn future_bytes(
    value: &impl Future<Output = Box<ClientReport>>,
) -> Result<usize, Error> {
    std::mem::size_of_val(value)
        .checked_add(2 * size_of::<ClientReport>())
        .ok_or_else(|| Fault::Overflow.into())
}

#[cfg(test)]
mod tests {
    use super::{Error, Fault, Limits, Rc, Registry};

    #[test]
    fn queued_clients_cannot_consume_the_last_operation_reservation() -> Result<(), Error> {
        let defaults = Limits::default();
        let limits = Limits {
            total_retained_bytes: defaults.operation_bytes + 64,
            ..defaults
        };
        let registry = Rc::new(Registry::new(limits, 8)?);
        let _first_client = registry.storage(40)?;
        assert!(
            matches!(registry.storage(17), Err(Error::Protocol(Fault::Capacity))),
            "idle clients must leave room for at least one operation"
        );

        let active = registry.permit()?;
        let _second_client = registry.storage(16)?;
        assert!(
            matches!(registry.storage(1), Err(Error::Protocol(Fault::Capacity))),
            "an active operation already consumes the reserved capacity"
        );

        drop(active);
        let _next_operation = registry.permit()?;
        Ok(())
    }
}
