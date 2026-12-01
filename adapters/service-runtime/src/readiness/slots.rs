//! Bounded, coalesced wakes for owners polled inside one task.

use gnunet_types::Error;
use std::{
    alloc::Layout,
    num::NonZeroU32,
    sync::{Arc, Mutex, MutexGuard, Weak},
    task::{Wake, Waker},
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Index(NonZeroU32);

impl Index {
    fn new(offset: usize) -> Option<Self> {
        NonZeroU32::new(u32::try_from(offset).ok()?.checked_add(1)?).map(Self)
    }

    fn offset(self) -> usize {
        self.0.get() as usize - 1
    }
}

#[derive(Default)]
struct Entry {
    signal: Option<Arc<Signal>>,
    before: Option<Index>,
    after: Option<Index>,
}

#[derive(Default)]
struct List {
    first: Option<Index>,
    last: Option<Index>,
    // The last eligible entry of the current poll. Later wakes wait their turn.
    end: Option<Index>,
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    ready: List,
    owner: Option<Waker>,
}

impl State {
    fn contains(&self, index: Index) -> bool {
        let entry = &self.entries[index.offset()];
        entry.before.is_some() || self.ready.first == Some(index)
    }

    fn schedule(&mut self, index: Index) -> bool {
        if self.contains(index) {
            return false;
        }
        self.entries[index.offset()].before = self.ready.last;
        if let Some(last) = self.ready.last {
            self.entries[last.offset()].after = Some(index);
        } else {
            self.ready.first = Some(index);
        }
        self.ready.last = Some(index);
        true
    }

    fn unlink(&mut self, index: Index) {
        let entry = &mut self.entries[index.offset()];
        let before = entry.before.take();
        let after = entry.after.take();
        if let Some(before) = before {
            self.entries[before.offset()].after = after;
        } else {
            self.ready.first = after;
        }
        if let Some(after) = after {
            self.entries[after.offset()].before = before;
        } else {
            self.ready.last = before;
        }
        if self.ready.end == Some(index) {
            self.ready.end = before;
        }
    }

    fn live(&self, index: Index) -> bool {
        self.entries
            .get(index.offset())
            .is_some_and(|entry| entry.signal.is_some())
    }

    fn pop(&mut self) -> Option<Index> {
        self.ready.end?;
        let index = self.ready.first?;
        self.unlink(index);
        Some(index)
    }
}

#[derive(Default)]
struct Inbox(Mutex<State>);

impl Inbox {
    #[expect(clippy::expect_used, reason = "readiness state must remain consistent")]
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("readiness queue poisoned")
    }
}

struct Signal {
    inbox: Weak<Inbox>,
    index: Index,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let Some(inbox) = self.inbox.upgrade() else {
            return;
        };
        let owner = {
            let mut state = inbox.lock();
            let current = state
                .entries
                .get(self.index.offset())
                .and_then(|entry| entry.signal.as_ref());
            // Kept wakers cannot wake a new occupant, even after reusing a slot.
            if current.is_some_and(|signal| Arc::ptr_eq(signal, self)) && state.schedule(self.index)
            {
                state.owner.take()
            } else {
                None
            }
        };
        if let Some(owner) = owner {
            owner.wake();
        }
    }
}

/// FIFO readiness for stable slots owned and driven by a single caller.
///
/// Each installed slot has one queue position regardless of how often it is
/// woken. Waking does not allocate or poll a child. Use a separate instance for
/// independently driven owners.
pub struct ReadySlots {
    inbox: Arc<Inbox>,
    limit: usize,
}

impl ReadySlots {
    /// Set the slot limit without allocating slot metadata.
    ///
    /// # Errors
    /// Returns a capacity error if the requested extent cannot be represented.
    pub fn new(limit: usize) -> Result<Self, Error> {
        u32::try_from(limit).map_err(|_| Error::Capacity)?;
        Layout::array::<Entry>(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            inbox: Arc::new(Inbox::default()),
            limit,
        })
    }

    /// Reserve storage for a slot before adopting its owner.
    ///
    /// # Errors
    /// Returns capacity errors for unrepresentable offsets, exceeded limits,
    /// or failed reservations.
    pub fn reserve(&self, offset: usize) -> Result<(), Error> {
        let index = Index::new(offset).ok_or(Error::Capacity)?;
        let required = index.offset() + 1;
        if required > self.limit {
            return Err(Error::Capacity);
        }
        let mut state = self.inbox.lock();
        let entries = &mut state.entries;
        if entries.capacity() < required {
            let capacity = entries
                .capacity()
                .saturating_mul(2)
                .max(required)
                .min(self.limit);
            entries
                .try_reserve_exact(capacity - entries.len())
                .map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    /// Install a reserved slot and mark its owner ready for an initial poll.
    ///
    /// # Errors
    /// Returns an error if the slot is outside the reserved storage or occupied.
    pub fn install(&self, offset: usize) -> Result<Waker, Error> {
        self.install_with_readiness(offset, true)
    }

    /// Install an owner whose I/O has not been enabled. The caller can schedule
    /// its first poll when interest starts.
    ///
    /// # Errors
    /// Returns an error if the slot is outside the reserved storage or occupied.
    pub fn install_parked(&self, offset: usize) -> Result<Waker, Error> {
        self.install_with_readiness(offset, false)
    }

    fn install_with_readiness(&self, offset: usize, ready: bool) -> Result<Waker, Error> {
        let index = Index::new(offset).ok_or(Error::Capacity)?;
        let signal = Arc::new(Signal {
            inbox: Arc::downgrade(&self.inbox),
            index,
        });
        let mut state = self.inbox.lock();
        if offset >= self.limit || offset >= state.entries.capacity() {
            return Err(Error::Capacity);
        }
        if offset >= state.entries.len() {
            state.entries.resize_with(offset + 1, Entry::default);
        }
        let entry = &mut state.entries[offset];
        if entry.signal.is_some() {
            return Err(Error::Conflict);
        }
        entry.signal = Some(Arc::clone(&signal));
        if ready {
            state.schedule(index);
        }
        Ok(Waker::from(signal))
    }

    /// Queue another local poll without waking the currently running owner.
    pub fn schedule(&self, offset: usize) {
        let Some(index) = Index::new(offset) else {
            return;
        };
        let mut state = self.inbox.lock();
        if state.live(index) {
            state.schedule(index);
        }
    }

    /// Queue all current slots after a change that affects every child.
    pub fn schedule_all(&self) {
        let mut state = self.inbox.lock();
        for offset in 0..state.entries.len() {
            if let Some(index) = Index::new(offset)
                && state.live(index)
            {
                state.schedule(index);
            }
        }
    }

    /// Begin a turn over ready slots and direct child wakes to the current owner.
    /// Returns whether this turn contains any ready slots. Later wakes remain
    /// queued for the next turn and can wake the owner even if this returns false.
    pub fn begin(&self, owner: &Waker) -> bool {
        let owner = owner.clone();
        let (previous, ready) = {
            let mut state = self.inbox.lock();
            state.ready.end = state.ready.last;
            let previous = if state.entries.is_empty() {
                state.owner.take()
            } else {
                state.owner.replace(owner)
            };
            (previous, state.ready.end.is_some())
        };
        drop(previous);
        ready
    }

    /// Take the next ready slot from this turn. New arrivals wait for another turn.
    pub fn pop(&self) -> Option<usize> {
        self.inbox.lock().pop().map(Index::offset)
    }

    /// Take the next slot and its installed waker, sharing the original wake identity.
    pub fn pop_with_waker(&self) -> Option<(usize, Waker)> {
        let mut state = self.inbox.lock();
        let offset = state.pop()?.offset();
        let signal = state.entries[offset].signal.as_ref()?;
        Some((offset, Waker::from(Arc::clone(signal))))
    }

    /// Whether any slots are ready, including wakes received during this turn.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.inbox.lock().ready.first.is_some()
    }

    /// Forget the original slot and invalidate its waker before the slot is reused.
    pub fn remove(&self, offset: usize) {
        let Some(index) = Index::new(offset) else {
            return;
        };
        let previous = {
            let mut state = self.inbox.lock();
            if !state.live(index) {
                return;
            }
            if state.contains(index) {
                state.unlink(index);
            }
            state.entries[offset].signal = None;
            while state
                .entries
                .last()
                .is_some_and(|entry| entry.signal.is_none())
            {
                state.entries.pop();
            }
            if state.entries.is_empty() {
                state.entries = Vec::new();
                state.owner.take()
            } else {
                let len = state.entries.len();
                if state.entries.capacity() > len.saturating_mul(2).max(8) {
                    state.entries.shrink_to_fit();
                }
                None
            }
        };
        drop(previous);
    }

    /// Forget every slot and drop the current owner waker.
    pub fn clear(&self) {
        let original = std::mem::take(&mut *self.inbox.lock());
        drop(original);
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadySlots, Wake, Waker};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert the delivered wake order and count"
    )]
    fn wakes_are_coalesced_and_deferred_to_the_current_owner() -> Result<(), gnunet_types::Error> {
        let ready = ReadySlots::new(2)?;
        ready.reserve(1)?;
        let first = ready.install(0)?;
        let second = ready.install(1)?;
        let previous = Arc::new(Count::default());
        let current = Arc::new(Count::default());
        assert!(ready.begin(&Waker::from(Arc::clone(&previous))));
        assert_eq!(ready.pop(), Some(0));
        assert_eq!(ready.pop(), Some(1));
        assert_eq!(ready.pop(), None);

        let owner = Waker::from(Arc::clone(&current));
        assert!(!ready.begin(&owner));
        first.wake_by_ref();
        first.wake_by_ref();
        second.wake_by_ref();
        assert_eq!(ready.pop(), None);
        assert!(ready.is_pending());
        assert_eq!(previous.0.load(Ordering::Relaxed), 0);
        assert_eq!(current.0.load(Ordering::Relaxed), 1);

        ready.begin(&owner);
        assert_eq!(ready.pop(), Some(0));
        ready.schedule(0);
        ready.remove(1);
        assert_eq!(ready.pop(), None, "new work stays outside the current turn");
        ready.begin(&owner);
        assert_eq!(ready.pop(), Some(0));
        assert_eq!(ready.pop(), None);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert stale waker isolation across slot reuse"
    )]
    fn retired_wakers_never_schedule_the_successor() -> Result<(), gnunet_types::Error> {
        let ready = ReadySlots::new(1)?;
        ready.reserve(0)?;
        let retired = ready.install(0)?;
        ready.remove(0);
        ready.reserve(0)?;
        drop(ready.install(0)?);
        ready.begin(Waker::noop());
        let (slot, successor) = ready
            .pop_with_waker()
            .ok_or(gnunet_types::Error::NotReady)?;
        assert_eq!(slot, 0);

        retired.wake();
        ready.begin(Waker::noop());
        assert_eq!(ready.pop(), None);
        successor.wake();
        ready.begin(Waker::noop());
        assert_eq!(ready.pop(), Some(0));
        assert_eq!(ready.pop(), None);
        Ok(())
    }
}
