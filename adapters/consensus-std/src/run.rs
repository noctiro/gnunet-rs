//! Pinned local futures keep every actual borrowed brand on its original stack.
use crate::{Bounds, Bridge, Error, ServerLimits, SessionReport, Sources, core};
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::{Framed, ReadStep},
};
use gnunet_types::{AbsoluteTime, Error as Fault};
use gnunet_wire::official::consensus::{ClientRequest, Join};
use std::{
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
mod input;
mod state;
use input::Input;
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
struct Key {
    owner: u64,
    global: [u8; 64],
}
pub(crate) struct Registry {
    keys: Vec<Key>,
}
impl Registry {
    pub fn new(max: usize) -> Result<Self, Fault> {
        let mut keys = Vec::new();
        keys.try_reserve_exact(max).map_err(|_| Fault::Capacity)?;
        Ok(Self { keys })
    }
    pub fn retained_bytes(&self) -> Result<usize, Fault> {
        self.keys
            .capacity()
            .checked_mul(std::mem::size_of::<Key>())
            .and_then(|n| {
                n.checked_add(
                    std::mem::size_of::<RefCell<Self>>() + 2 * std::mem::size_of::<usize>(),
                )
            })
            .ok_or(Fault::Overflow)
    }
}
struct Lease {
    registry: Rc<RefCell<Registry>>,
    owner: u64,
    released: bool,
}
impl Lease {
    fn claim(registry: Rc<RefCell<Registry>>, owner: u64, global: [u8; 64]) -> Result<Self, Error> {
        {
            let mut keys = registry.try_borrow_mut().map_err(|_| Fault::Conflict)?;
            if keys.keys.iter().any(|key| key.global == global) {
                return Err(Fault::Conflict.into());
            }
            if keys.keys.len() == keys.keys.capacity() {
                return Err(Fault::Capacity.into());
            }
            keys.keys.push(Key { owner, global });
        }
        Ok(Self {
            registry,
            owner,
            released: false,
        })
    }
    fn release(&mut self) -> Result<(), Error> {
        if self.released {
            return Ok(());
        }
        let mut keys = self
            .registry
            .try_borrow_mut()
            .map_err(|_| Fault::Conflict)?;
        let at = keys
            .keys
            .iter()
            .position(|key| key.owner == self.owner)
            .ok_or(Fault::StaleGeneration)?;
        keys.keys.swap_remove(at);
        self.released = true;
        Ok(())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _actual = self.release();
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Origin {
    pub overall: Bounds,
    pub first: Bounds,
}
pub(crate) fn origin(
    clock: &dyn RuntimeClock,
    limits: ServerLimits,
    start: Instant,
) -> Result<Origin, Error> {
    let hard = start.checked_add(limits.operation).ok_or(Fault::Overflow)?;
    let first_hard = start
        .checked_add(limits.first_input)
        .ok_or(Fault::Overflow)?
        .min(hard);
    let now = clock.sample()?.now.as_micros();
    let us = |duration: Duration| u64::try_from(duration.as_micros()).map_err(|_| Fault::Overflow);
    let expires = now
        .checked_add(us(limits.operation)?)
        .filter(|n| *n != u64::MAX)
        .ok_or(Fault::Overflow)?;
    let first = now
        .checked_add(us(limits.first_input)?)
        .filter(|n| *n != u64::MAX)
        .ok_or(Fault::Overflow)?
        .min(expires);
    if Instant::now() >= first_hard {
        return Err(Fault::Deadline.into());
    }
    Ok(Origin {
        overall: Bounds { expires, hard },
        first: Bounds {
            expires: first,
            hard: first_hard,
        },
    })
}
pub(super) fn check(
    clock: &dyn RuntimeClock,
    bounds: Bounds,
    control: &Control,
) -> Result<u64, Error> {
    if let Some(reason) = control.reason() {
        return Err(reason.into());
    }
    if Instant::now() >= bounds.hard {
        return Err(Fault::Deadline.into());
    }
    let now = clock.sample()?.now.as_micros();
    if let Some(reason) = control.reason() {
        return Err(reason.into());
    }
    if Instant::now() >= bounds.hard || now >= bounds.expires {
        return Err(Fault::Deadline.into());
    }
    Ok(now)
}
struct Wait {
    bounds: Bounds,
    canonical: Pin<Box<Deadline>>,
    native: Pin<Box<tokio::time::Sleep>>,
}
impl Wait {
    fn new(clock: Arc<dyn RuntimeClock>, bounds: Bounds) -> Result<Self, Error> {
        Ok(Self {
            bounds,
            canonical: Box::pin(Deadline::at(
                clock,
                AbsoluteTime::from_micros(bounds.expires),
            )?),
            native: Box::pin(tokio::time::sleep_until(bounds.hard.into())),
        })
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        if Instant::now() >= self.bounds.hard || self.native.as_mut().poll(cx).is_ready() {
            return Err(Fault::Deadline.into());
        }
        match self.canonical.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Err(Fault::Deadline.into()),
            Poll::Ready(Err(error)) => Err(error.into()),
            Poll::Pending => Ok(()),
        }
    }
}
async fn read_join<'io>(
    io: &'io mut Framed<()>,
    clock: &Arc<dyn RuntimeClock>,
    first_bounds: Bounds,
    partial_timeout: Duration,
    control: &Control,
    report: &mut SessionReport,
) -> Result<Join<'io>, Error> {
    let mut first = Wait::new(clock.clone(), first_bounds)?;
    let mut partial = None;
    let mut bytes_read = 0usize;
    let readiness = poll_fn(|cx| -> Poll<Result<(), Error>> {
        check(clock.as_ref(), first_bounds, control)?;
        first.poll(cx)?;
        if let Some(wait) = &mut partial {
            Wait::poll(wait, cx)?;
        }
        if io.frame().is_some() {
            return Poll::Ready(Ok(()));
        }
        // A fallible shared provider above may have consumed the native hard.
        if Instant::now() >= first_bounds.hard {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        let before_read = Instant::now();
        match io.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(Err(Fault::Closed.into())),
            Poll::Ready(Ok(ReadStep::Progress { bytes, .. })) => {
                bytes_read = bytes_read.checked_add(bytes).ok_or(Fault::Overflow)?;
                if bytes != 0 && partial.is_none() {
                    let mut bounds = Bounds::new(clock.as_ref(), partial_timeout)?;
                    bounds.expires = bounds.expires.min(first_bounds.expires);
                    bounds.hard = bounds.hard.min(first_bounds.hard).min(
                        before_read
                            .checked_add(partial_timeout)
                            .ok_or(Fault::Overflow)?,
                    );
                    partial = Some(Wait::new(clock.clone(), bounds)?);
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    })
    .await;
    let result = readiness.and_then(|()| {
        let bytes = io.frame().ok_or(Fault::NotReady)?;
        let ClientRequest::Join(join) = ClientRequest::decode(bytes)? else {
            return Err(Fault::Malformed.into());
        };
        check(clock.as_ref(), first_bounds, control)?;
        Ok(join)
    });
    if result.is_err() {
        report.retired_input_bytes = report.retired_input_bytes.saturating_add(bytes_read);
    }
    result
}
/// The JOIN and subsequent SET operations are bound to the configured local peer.
pub(crate) async fn session(
    id: u64,
    mut io: Framed<()>,
    sources: Sources,
    limits: ServerLimits,
    origin: Origin,
    registry: Rc<RefCell<Registry>>,
    control: Rc<Control>,
) -> SessionReport {
    let mut report = SessionReport::default();
    let Some(loss_slots) = limits
        .bridge
        .core
        .sets
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
    else {
        io.retire();
        report.primary = Some(Fault::Overflow.into());
        report.physical_closed = true;
        return report;
    };
    if report.set_losses.try_reserve_exact(loss_slots).is_err() {
        io.retire();
        report.primary = Some(Fault::Capacity.into());
        report.physical_closed = true;
        return report;
    }
    let clock = sources.clock();
    let join = match read_join(
        &mut io,
        &clock,
        origin.first,
        limits.partial_input,
        &control,
        &mut report,
    )
    .await
    {
        Ok(join) => join,
        Err(error) => {
            io.retire();
            report.primary = Some(error);
            report.physical_closed = true;
            return report;
        }
    };
    let core_domain = core::Instance::new();
    let local = sources.local;
    let result = (|| -> Result<(Bridge<'_>, Bounds), Error> {
        let native_before_sample = Instant::now();
        let now = check(clock.as_ref(), origin.overall, &control)?;
        let remaining = join
            .deadline
            .checked_sub(now)
            .filter(|&remaining| remaining != 0)
            .ok_or(Fault::Deadline)?;
        let original = Bounds {
            expires: origin.overall.expires.min(join.deadline),
            hard: native_before_sample
                .checked_add(Duration::from_micros(remaining))
                .unwrap_or(origin.overall.hard)
                .min(origin.overall.hard),
        };
        let now = check(clock.as_ref(), original, &control)?;
        let factory = crate::Factory::new(sources.set)?;
        let bridge = Bridge::new(
            &core_domain,
            local,
            join,
            factory,
            limits.bridge,
            original,
            now,
        )?;
        Ok((bridge, original))
    })();
    io.release_frame();
    let (mut bridge, original) = match result {
        Ok(admitted) => admitted,
        Err(error) => {
            io.retire();
            report.primary = Some(error);
            report.physical_closed = true;
            return report;
        }
    };
    let input = Input::new(io);
    report.local_peer = Some(local);
    let mut lease = match Lease::claim(registry, id, bridge.session().global_id()) {
        Ok(lease) => Some(lease),
        Err(error) => {
            report.primary = Some(error);
            if let Err(cleanup) = bridge.cancel(Fault::Conflict) {
                report.cleanup = Some(cleanup);
            }
            None
        }
    };
    let mut state = state::State::new(
        input,
        bridge,
        state::Admission {
            clock,
            limits,
            original,
            control: &control,
        },
        report,
    );
    let mut report = poll_fn(|cx| state.poll(cx)).await;
    if let Some(lease) = &mut lease
        && let Err(error) = lease.release()
    {
        report.cleanup.get_or_insert(error);
        report.undrained = report.undrained.saturating_add(1);
    }
    report
}

#[cfg(all(test, unix))]
mod tests;
