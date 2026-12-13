//! Bounded, coalesced wakes for owners polled inside one task.

use gnunet_types::Error;
use std::{
    alloc::Layout,
    mem::size_of,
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
    registrations: usize,
    ready: List,
    owner: Option<Waker>,
}

impl State {
    fn begin_turn(&mut self) -> bool {
        self.ready.end = self.ready.last;
        self.ready.end.is_some()
    }

    fn growth_target(&self, required: usize, limit: usize) -> usize {
        self.entries
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(limit)
    }

    fn reserve(&mut self, required: usize, limit: usize) -> Result<(), Error> {
        if self.entries.capacity() < required {
            let capacity = self.growth_target(required, limit);
            self.entries
                .try_reserve_exact(capacity - self.entries.len())
                .map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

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
    #[expect(
        clippy::expect_used,
        reason = "an interrupted update may leave the linked FIFO invalid; poison recovery cannot resume it"
    )]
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

    /// Heap storage budget at the configured limit, excluding this value and
    /// retired registrations still held by external wakers.
    ///
    /// # Errors
    /// Returns overflow if the requested storage cannot be represented.
    pub fn storage_commitment_bytes(limit: usize) -> Result<usize, Error> {
        Self::storage_bytes(limit, limit)
    }

    fn storage_bytes(capacity: usize, registrations: usize) -> Result<usize, Error> {
        // The two Arc counters precede the value in each allocation.
        fn shared<T>() -> Result<usize, Error> {
            let (layout, _) = Layout::new::<[usize; 2]>()
                .extend(Layout::new::<T>())
                .map_err(|_| Error::Overflow)?;
            Ok(layout.pad_to_align().size())
        }

        let inbox = shared::<Inbox>()?;
        let signals = registrations
            .checked_mul(shared::<Signal>()?)
            .ok_or(Error::Overflow)?;
        capacity
            .checked_mul(size_of::<Entry>())
            .and_then(|bytes| bytes.checked_add(signals))
            .and_then(|bytes| bytes.checked_add(inbox))
            .ok_or(Error::Overflow)
    }

    /// Current inbox, slot capacity and live registrations. Retired wakers
    /// retained by other owners are excluded, as in [`Self::storage_commitment_bytes`].
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        let state = self.inbox.lock();
        Self::storage_bytes(state.entries.capacity(), state.registrations)
    }

    /// Register an initially ready slot within a total queue storage budget.
    /// A capacity refusal leaves the queue and its reservations unchanged.
    pub fn register_bounded(&self, offset: usize, max_bytes: usize) -> Result<Waker, Error> {
        let index = self.index(offset)?;
        let mut state = self.inbox.lock();
        if state.live(index) {
            return Err(Error::Conflict);
        }
        let fixed = Self::storage_bytes(0, state.registrations + 1)?;
        let capacity = max_bytes.checked_sub(fixed).ok_or(Error::Capacity)? / size_of::<Entry>();
        if state.entries.capacity() > capacity || offset >= capacity {
            return Err(Error::Capacity);
        }
        if offset >= state.entries.capacity() {
            let target = state.growth_target(offset + 1, self.limit.min(capacity));
            let mut replacement = Vec::new();
            replacement
                .try_reserve_exact(target)
                .map_err(|_| Error::Capacity)?;
            if replacement.capacity() > capacity {
                return Err(Error::Capacity);
            }
            replacement.append(&mut state.entries);
            state.entries = replacement;
        }
        self.install_in(&mut state, index, true)
    }

    /// Reserve storage for a slot before adopting its owner.
    ///
    /// # Errors
    /// Returns capacity errors for unrepresentable offsets, exceeded limits,
    /// or failed reservations.
    pub fn reserve(&self, offset: usize) -> Result<(), Error> {
        let index = self.index(offset)?;
        self.inbox.lock().reserve(index.offset() + 1, self.limit)
    }

    /// Reserve and install a slot in one operation, ready for its initial poll.
    ///
    /// # Errors
    /// Returns a capacity error if the slot cannot be reserved, or a conflict
    /// if the slot already belongs to a live source.
    pub fn register(&self, offset: usize) -> Result<Waker, Error> {
        self.register_with_readiness(offset, true)
    }

    /// Reserve and install a slot without scheduling its first poll.
    ///
    /// # Errors
    /// Returns a capacity error if the slot cannot be reserved, or a conflict
    /// if the slot already belongs to a live source.
    pub fn register_parked(&self, offset: usize) -> Result<Waker, Error> {
        self.register_with_readiness(offset, false)
    }

    fn register_with_readiness(&self, offset: usize, ready: bool) -> Result<Waker, Error> {
        let index = self.index(offset)?;
        let mut state = self.inbox.lock();
        state.reserve(offset + 1, self.limit)?;
        self.install_in(&mut state, index, ready)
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
        let index = self.index(offset)?;
        let mut state = self.inbox.lock();
        if offset >= state.entries.capacity() {
            return Err(Error::Capacity);
        }
        self.install_in(&mut state, index, ready)
    }

    fn index(&self, offset: usize) -> Result<Index, Error> {
        if offset >= self.limit {
            return Err(Error::Capacity);
        }
        Index::new(offset).ok_or(Error::Capacity)
    }

    fn install_in(&self, state: &mut State, index: Index, ready: bool) -> Result<Waker, Error> {
        let offset = index.offset();
        if offset >= state.entries.len() {
            state.entries.resize_with(offset + 1, Entry::default);
        }
        let entry = &mut state.entries[offset];
        if entry.signal.is_some() {
            return Err(Error::Conflict);
        }
        let signal = Arc::new(Signal {
            inbox: Arc::downgrade(&self.inbox),
            index,
        });
        entry.signal = Some(Arc::clone(&signal));
        state.registrations += 1;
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
        {
            let mut state = self.inbox.lock();
            if state.entries.is_empty()
                || state
                    .owner
                    .as_ref()
                    .is_some_and(|registered| registered.will_wake(owner))
            {
                return state.begin_turn();
            }
        }
        // Clone and drop outside the lock: custom wakers can call into the inbox.
        let owner = owner.clone();
        let (previous, ready) = {
            let mut state = self.inbox.lock();
            let previous = if state.entries.is_empty() {
                None
            } else {
                state.owner.replace(owner)
            };
            (previous, state.begin_turn())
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
            state.registrations -= 1;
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
    fn bounded_registration_charges_spare_slots_and_only_live_signals()
    -> Result<(), gnunet_types::Error> {
        let ready = ReadySlots::new(8)?;
        let empty = ReadySlots::storage_commitment_bytes(0)?;
        let one = ReadySlots::storage_commitment_bytes(1)?;
        assert_eq!(ready.retained_bytes()?, empty);
        assert_eq!(
            ready.register_bounded(0, one - 1).err(),
            Some(gnunet_types::Error::Capacity)
        );
        assert_eq!(ready.retained_bytes()?, empty);
        let original = ready.register_bounded(0, one)?;
        assert_eq!(ready.retained_bytes()?, one);
        let sparse = ReadySlots::storage_bytes(3, 2)?;
        drop(ready.register_bounded(2, sparse)?);
        assert_eq!(ready.retained_bytes()?, sparse);
        ready.remove(0);
        assert_eq!(ready.retained_bytes()?, ReadySlots::storage_bytes(3, 1)?);
        assert_eq!(
            ready.register_bounded(1, sparse - 1).err(),
            Some(gnunet_types::Error::Capacity)
        );
        drop(ready.register_bounded(1, sparse)?);
        let three = ReadySlots::storage_commitment_bytes(3)?;
        drop(ready.register_bounded(0, three)?);
        assert_eq!(ready.retained_bytes()?, three);
        original.wake();
        ready.clear();
        assert_eq!(ready.retained_bytes()?, empty);
        Ok(())
    }

    #[test]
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
    fn retired_wakers_never_schedule_the_successor() -> Result<(), gnunet_types::Error> {
        let ready = ReadySlots::new(1)?;
        assert_eq!(ready.register(1).err(), Some(gnunet_types::Error::Capacity));
        let retired = ready.register(0)?;
        assert_eq!(ready.register(0).err(), Some(gnunet_types::Error::Conflict));
        ready.remove(0);
        drop(ready.register(0)?);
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
