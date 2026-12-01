//! Coalesced native and local readiness for original application links.

use gnunet_types::Error;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};

#[derive(Default)]
struct State {
    // IDs after the last visit come first. Wakes for earlier IDs form a
    // second sorted run, which becomes eligible at the start of the next turn.
    ids: VecDeque<u64>,
    after: Option<u64>,
    live: usize,
    waiter: Option<Waker>,
}

impl State {
    fn deferred(&self, id: u64) -> bool {
        self.after.is_some_and(|after| id <= after)
    }

    fn position(&self, id: u64) -> Result<usize, usize> {
        self.ids
            .binary_search_by_key(&(self.deferred(id), id), |&other| {
                (self.deferred(other), other)
            })
    }

    fn schedule(&mut self, id: u64) -> Option<Waker> {
        let Err(position) = self.position(id) else {
            return None;
        };
        // Register reserves one slot for each live link before it can signal.
        self.ids.insert(position, id);
        self.waiter.take()
    }

    fn begin(&mut self) {
        if let Some(after) = self.after.take() {
            let split = self.ids.partition_point(|&id| id > after);
            self.ids.rotate_left(split);
        }
    }

    fn next(&mut self) -> Option<u64> {
        let id = *self.ids.front()?;
        if self.deferred(id) {
            return None;
        }
        self.ids.pop_front();
        self.after = Some(id);
        Some(id)
    }
}

#[derive(Default)]
struct Inbox(Mutex<State>);

impl Inbox {
    #[expect(
        clippy::expect_used,
        reason = "Poisoning indicates a broken internal queue invariant"
    )]
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("CORE application readiness poisoned")
    }
}

#[derive(Default)]
pub(crate) struct ReadyClients(Arc<Inbox>);

impl ReadyClients {
    pub(crate) fn register(&self, id: u64, limit: usize) -> Result<Registration, Error> {
        let waiter = {
            let mut state = self.0.lock();
            if state.live >= limit {
                return Err(Error::Capacity);
            }
            let live = state.live + 1;
            let additional = live - state.ids.len();
            state
                .ids
                .try_reserve(additional)
                .map_err(|_| Error::Capacity)?;
            state.live = live;
            state.schedule(id)
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
        Ok(Registration(Arc::new(Signal {
            inbox: Arc::downgrade(&self.0),
            id,
            retired: AtomicBool::new(false),
        })))
    }

    pub(crate) fn begin(&self) {
        let previous = {
            let mut state = self.0.lock();
            state.begin();
            state.waiter.take()
        };
        drop(previous);
    }

    pub(crate) fn next(&self) -> Option<u64> {
        self.0.lock().next()
    }

    // Arm the current task only if the turn left no runnable work. Checking and
    // arming under one lock closes the race with a native readiness callback.
    pub(crate) fn finish(&self, owner: &Waker) -> bool {
        let owner = owner.clone();
        let mut state = self.0.lock();
        if !state.ids.is_empty() {
            return true;
        }
        if state.live != 0 {
            let previous = state.waiter.replace(owner);
            drop(state);
            drop(previous);
        }
        false
    }
}

struct Signal {
    inbox: Weak<Inbox>,
    id: u64,
    // Read and changed under the inbox lock, even if the driver still has a
    // copy of the waker after dropping the original connection.
    retired: AtomicBool,
}

impl Signal {
    fn notify(&self) {
        let Some(inbox) = self.inbox.upgrade() else {
            return;
        };
        let waiter = {
            let mut state = inbox.lock();
            if self.retired.load(Ordering::Relaxed) {
                return;
            }
            state.schedule(self.id)
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.notify();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// The physical owner holds the registration until it closes the original link.
pub(crate) struct Registration(Arc<Signal>);

impl Registration {
    pub(crate) fn notifier(&self) -> Notifier {
        Notifier(Arc::clone(&self.0))
    }

    pub(super) fn waker(&self) -> Waker {
        Waker::from(Arc::clone(&self.0))
    }

    pub(super) fn schedule(&self) {
        self.0.notify();
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(inbox) = self.0.inbox.upgrade() {
            let waiter = {
                let mut state = inbox.lock();
                self.0.retired.store(true, Ordering::Relaxed);
                if let Ok(position) = state.position(self.0.id) {
                    state.ids.remove(position);
                }
                state.live -= 1;
                if state.live == 0 {
                    state.waiter.take()
                } else {
                    None
                }
            };
            drop(waiter);
        }
    }
}

/// Domain code can request a poll without keeping the physical link alive.
pub(crate) struct Notifier(Arc<Signal>);

impl Notifier {
    pub(crate) fn notify(&self) {
        self.0.notify();
    }
}
