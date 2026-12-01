//! One readiness latch for the caller's whole Quinn driver pool.
use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};

enum Registration {
    Open(Option<Waker>),
    Closed,
}

struct Signal {
    requested: AtomicBool,
    registration: Mutex<Registration>,
}

impl Signal {
    fn lock(&self) -> MutexGuard<'_, Registration> {
        self.registration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn request(&self) {
        // Publish every wake to the following turn, including coalesced wakes.
        if self.requested.swap(true, Ordering::AcqRel) {
            return;
        }
        let owner = match &mut *self.lock() {
            Registration::Open(owner) => owner.take(),
            Registration::Closed => None,
        };
        if let Some(owner) = owner {
            owner.wake();
        }
    }
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.request();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.request();
    }
}

pub(super) struct Ready {
    signal: Arc<Signal>,
    driver_waker: Waker,
}

impl Ready {
    pub(super) fn new() -> Self {
        let signal = Arc::new(Signal {
            requested: AtomicBool::new(false),
            registration: Mutex::new(Registration::Open(None)),
        });
        Self {
            driver_waker: Waker::from(signal.clone()),
            signal,
        }
    }

    pub(super) fn request(&self) {
        self.signal.request();
    }

    // Register before clearing the latch so a concurrent wake either belongs
    // to this turn or schedules another one. Wake callbacks run outside the lock.
    pub(super) fn begin(&self, owner: &Waker) -> Option<&Waker> {
        let owner = owner.clone();
        let old = match &mut *self.signal.lock() {
            Registration::Open(current) => current.replace(owner),
            Registration::Closed => return None,
        };
        drop(old);
        self.signal
            .requested
            .swap(false, Ordering::AcqRel)
            .then_some(&self.driver_waker)
    }

    pub(super) fn close(&self) {
        let registration = core::mem::replace(&mut *self.signal.lock(), Registration::Closed);
        drop(registration);
    }
}
