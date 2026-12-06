use crate::{Error, Limits};
use gnunet_types::Error as Fault;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    mem::size_of,
    rc::Rc,
    task::{Context, Poll, Waker},
};

struct Waiter {
    line: u64,
    wake: Waker,
}

pub(crate) struct Registry {
    lines: Cell<usize>,
    calls: Cell<usize>,
    reserved: Cell<usize>,
    failed: Cell<bool>,
    waiters: RefCell<VecDeque<Waiter>>,
    limits: Limits,
}

impl Registry {
    pub fn plan(limits: Limits, fixed: usize) -> Result<(), Fault> {
        Self::reservation(limits, fixed, limits.clients).map(|_| ())
    }

    fn reservation(limits: Limits, fixed: usize, waiters: usize) -> Result<usize, Fault> {
        let metadata = waiters
            .checked_mul(size_of::<Waiter>())
            .and_then(|n| n.checked_add(size_of::<Self>() + 2 * size_of::<usize>()))
            .and_then(|n| n.checked_add(fixed))
            .ok_or(Fault::Overflow)?;
        let first = metadata
            .checked_add(limits.line_bytes)
            .ok_or(Fault::Overflow)?;
        if first > limits.total_retained_bytes {
            return Err(Fault::Capacity);
        }
        Ok(metadata)
    }

    pub fn new(limits: Limits, fixed: usize) -> Result<Self, Error> {
        Self::plan(limits, fixed)?;
        let mut waiters = VecDeque::new();
        waiters
            .try_reserve_exact(limits.clients)
            .map_err(|_| Fault::Capacity)?;
        Ok(Self {
            lines: Cell::new(0),
            calls: Cell::new(0),
            reserved: Cell::new(Self::reservation(limits, fixed, waiters.capacity())?),
            failed: Cell::new(false),
            waiters: RefCell::new(waiters),
            limits,
        })
    }

    pub fn healthy(&self) -> bool {
        !self.failed.get()
    }

    pub fn pending(&self) -> usize {
        self.lines.get().saturating_add(self.calls.get())
    }

    pub fn line(self: &Rc<Self>, id: u64) -> Result<(LineLease, CallQuota), Error> {
        let n = self.lines.get().checked_add(1).ok_or(Fault::Overflow)?;
        let bytes = self
            .reserved
            .get()
            .checked_add(self.limits.line_bytes)
            .ok_or(Fault::Overflow)?;
        if !self.healthy() {
            return Err(Fault::NotReady.into());
        }
        if n > self.limits.clients || bytes > self.limits.total_retained_bytes {
            return Err(Fault::Capacity.into());
        }
        self.lines.set(n);
        self.reserved.set(bytes);
        Ok((
            LineLease {
                registry: self.clone(),
            },
            CallQuota {
                registry: self.clone(),
                line: id,
            },
        ))
    }

    fn unpark(&self, line: u64) {
        let removed = {
            let mut waiters = self.waiters.borrow_mut();
            waiters
                .iter()
                .position(|waiter| waiter.line == line)
                .and_then(|index| waiters.remove(index))
        };
        drop(removed);
    }

    fn park(&self, line: u64, waker: &Waker) -> Result<(), Fault> {
        if self
            .waiters
            .borrow()
            .iter()
            .any(|waiter| waiter.line == line && waiter.wake.will_wake(waker))
        {
            return Ok(());
        }
        let wake = waker.clone();
        let mut waiters = self.waiters.borrow_mut();
        if let Some(waiter) = waiters.iter_mut().find(|waiter| waiter.line == line) {
            let original = std::mem::replace(&mut waiter.wake, wake);
            drop(waiters);
            drop(original);
        } else if waiters.len() < self.limits.clients {
            waiters.push_back(Waiter { line, wake });
        } else {
            return Err(Fault::Conflict);
        }
        Ok(())
    }

    fn wake_waiters(&self) {
        loop {
            let waiter = self.waiters.borrow_mut().pop_front();
            let Some(waiter) = waiter else {
                return;
            };
            waiter.wake.wake();
        }
    }
}

/// Retains the line reservation until its terminal report is delivered.
pub(crate) struct LineLease {
    registry: Rc<Registry>,
}

impl Drop for LineLease {
    fn drop(&mut self) {
        match (
            self.registry.lines.get().checked_sub(1),
            self.registry
                .reserved
                .get()
                .checked_sub(self.registry.limits.line_bytes),
        ) {
            (Some(n), Some(b)) => {
                self.registry.lines.set(n);
                self.registry.reserved.set(b);
            }
            _ => self.registry.failed.set(true),
        }
    }
}

/// One running line's access to the shared call limit and its pending wake.
pub(crate) struct CallQuota {
    registry: Rc<Registry>,
    line: u64,
}

impl CallQuota {
    pub fn healthy(&self) -> bool {
        self.registry.healthy()
    }

    /// Inbound admission refuses a full quota without parking the line.
    pub fn try_acquire(&self) -> Result<CallLease, Fault> {
        let registry = &self.registry;
        if !registry.healthy() {
            return Err(Fault::NotReady);
        }
        let n = registry.calls.get();
        if n >= registry.limits.calls {
            return Err(Fault::Capacity);
        }
        registry.calls.set(n + 1);
        Ok(CallLease {
            registry: registry.clone(),
        })
    }

    /// An outgoing request holds the original input until another call frees space.
    pub fn poll_acquire(&self, cx: &mut Context<'_>) -> Poll<Result<CallLease, Fault>> {
        match self.try_acquire() {
            Err(Fault::Capacity) => {
                self.registry.park(self.line, cx.waker())?;
                Poll::Pending
            }
            result => {
                self.registry.unpark(self.line);
                Poll::Ready(result)
            }
        }
    }
}

impl Drop for CallQuota {
    fn drop(&mut self) {
        self.registry.unpark(self.line);
    }
}

pub(crate) struct CallLease {
    registry: Rc<Registry>,
}

impl Drop for CallLease {
    fn drop(&mut self) {
        let calls = self.registry.calls.get();
        if let Some(n) = calls.checked_sub(1) {
            self.registry.calls.set(n);
            if calls == self.registry.limits.calls {
                self.registry.wake_waiters();
            }
        } else {
            self.registry.failed.set(true);
        }
    }
}
