//! Retention credits travel with immutable images, including on a disk worker.

#[cfg(not(target_has_atomic = "ptr"))]
pub(crate) use alloc::rc::Rc as Shared;
#[cfg(target_has_atomic = "ptr")]
pub(crate) use alloc::sync::Arc as Shared;
#[cfg(not(target_has_atomic = "ptr"))]
use core::cell::Cell;
#[cfg(target_has_atomic = "ptr")]
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use gnunet_types::Error;

pub(crate) struct Budget {
    #[cfg(target_has_atomic = "ptr")]
    live: AtomicBool,
    #[cfg(not(target_has_atomic = "ptr"))]
    live: Cell<bool>,
    #[cfg(target_has_atomic = "ptr")]
    used: AtomicUsize,
    #[cfg(not(target_has_atomic = "ptr"))]
    used: Cell<usize>,
    maximum: usize,
}

pub(crate) struct Lease {
    pub(super) budget: Shared<Budget>,
    bytes: usize,
}

impl Budget {
    pub(super) fn new(maximum: usize) -> Self {
        Self {
            live: true.into(),
            used: 0.into(),
            maximum,
        }
    }

    pub(crate) fn is_live(&self) -> bool {
        #[cfg(target_has_atomic = "ptr")]
        return self.live.load(Ordering::Acquire);
        #[cfg(not(target_has_atomic = "ptr"))]
        self.live.get()
    }

    pub(super) fn stop(&self) {
        #[cfg(target_has_atomic = "ptr")]
        self.live.store(false, Ordering::Release);
        #[cfg(not(target_has_atomic = "ptr"))]
        self.live.set(false);
    }

    pub(super) fn reserve(self: &Shared<Self>, bytes: usize) -> Result<Lease, Error> {
        let next = |used: usize| used.checked_add(bytes).filter(|next| *next <= self.maximum);
        let refused = |used: usize| {
            if used.checked_add(bytes).is_none() {
                Error::Overflow
            } else {
                Error::Capacity
            }
        };
        #[cfg(target_has_atomic = "ptr")]
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, next)
            .map_err(refused)?;
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            let used = self.used.get();
            self.used.set(next(used).ok_or_else(|| refused(used))?);
        }
        Ok(Lease {
            budget: self.clone(),
            bytes,
        })
    }

    fn release(&self, bytes: usize) -> Result<(), Error> {
        #[cfg(target_has_atomic = "ptr")]
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_sub(bytes)
            })
            .map_err(|_| Error::Conflict)?;
        #[cfg(not(target_has_atomic = "ptr"))]
        self.used
            .set(self.used.get().checked_sub(bytes).ok_or(Error::Conflict)?);
        Ok(())
    }
}

impl Lease {
    pub(super) fn shrink(&mut self, bytes: usize) -> Result<(), Error> {
        let release = self.bytes.checked_sub(bytes).ok_or(Error::Capacity)?;
        self.budget.release(release)?;
        self.bytes = bytes;
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _released = self.budget.release(self.bytes);
    }
}
