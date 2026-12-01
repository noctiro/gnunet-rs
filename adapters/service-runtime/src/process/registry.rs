//! Storage shared by the native process registries. OS authority stays in the live rows.

use gnunet_resources::{try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;
use std::collections::VecDeque;

const IDLE_ROWS: usize = 4;

enum Receipts<E, U> {
    Exits(VecDeque<E>),
    WithUsage(VecDeque<(E, Option<U>)>),
}

/// Live processes and untaken receipts share one admission limit.
pub(super) struct ChildRows<A, E, U> {
    active: Vec<A>,
    receipts: Receipts<E, U>,
    limit: usize,
}

/// Both the live row and its eventual retirement space are already reserved.
pub(super) struct Admission<'a, A>(&'a mut Vec<A>);

impl<A> Admission<'_, A> {
    pub(super) fn insert(self, active: A) {
        self.0.push(active);
    }
}

impl<A, E, U> ChildRows<A, E, U> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::Capacity);
        }
        validate_array_capacity::<A>(limit)?;
        validate_array_capacity::<E>(limit)?;
        Ok(Self {
            active: Vec::new(),
            receipts: Receipts::Exits(VecDeque::new()),
            limit,
        })
    }

    pub(super) fn enable_usage(&mut self) -> Result<(), Error> {
        if !self.collects_usage() {
            if self.in_use() != 0 {
                return Err(Error::Conflict);
            }
            validate_array_capacity::<(E, Option<U>)>(self.limit)?;
            self.receipts = Receipts::WithUsage(VecDeque::new());
        }
        Ok(())
    }

    pub(super) fn collects_usage(&self) -> bool {
        matches!(self.receipts, Receipts::WithUsage(_))
    }

    pub(super) fn active(&self) -> &[A] {
        &self.active
    }

    pub(super) fn active_mut(&mut self) -> &mut [A] {
        &mut self.active
    }

    pub(super) fn completed_len(&self) -> usize {
        match &self.receipts {
            Receipts::Exits(rows) => rows.len(),
            Receipts::WithUsage(rows) => rows.len(),
        }
    }

    pub(super) fn in_use(&self) -> usize {
        self.active.len() + self.completed_len()
    }

    #[cfg(windows)]
    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    pub(super) fn has_credit(&self) -> bool {
        self.in_use() < self.limit
    }

    pub(super) fn reserve(&mut self) -> Result<Admission<'_, A>, Error> {
        if !self.has_credit() {
            return Err(Error::Capacity);
        }
        try_reserve_bounded(&mut self.active, self.limit, 1)?;
        // All active children may exit before any prior receipt is taken.
        let pending = self.active.len() + 1;
        match &mut self.receipts {
            Receipts::Exits(rows) => try_reserve_bounded_deque(rows, self.limit, pending)?,
            Receipts::WithUsage(rows) => try_reserve_bounded_deque(rows, self.limit, pending)?,
        }
        Ok(Admission(&mut self.active))
    }

    /// Retire one live row into its previously reserved receipt space.
    pub(super) fn complete(&mut self, index: usize, receipt: impl FnOnce(A) -> (E, Option<U>)) {
        let (event, usage) = receipt(self.active.swap_remove(index));
        match &mut self.receipts {
            Receipts::Exits(rows) => rows.push_back(event),
            Receipts::WithUsage(rows) => rows.push_back((event, usage)),
        }
        self.release_idle_capacity();
    }

    /// Remove original authority without reserving storage for any new receipt.
    pub(super) fn remove_active(&mut self, index: usize) -> A {
        let active = self.active.swap_remove(index);
        self.release_idle_capacity();
        active
    }

    /// Transform an admitted row using its original credit and backing.
    #[cfg(windows)]
    pub(super) fn update_active<R>(&mut self, index: usize, update: impl FnOnce(A) -> (A, R)) -> R {
        let (active, result) = update(self.active.swap_remove(index));
        self.active.push(active);
        result
    }

    pub(super) fn take_front(&mut self) -> Option<(E, Option<U>)> {
        let receipt = match &mut self.receipts {
            Receipts::Exits(rows) => rows.pop_front().map(|event| (event, None)),
            Receipts::WithUsage(rows) => rows.pop_front(),
        }?;
        self.release_idle_capacity();
        Some(receipt)
    }

    #[cfg(windows)]
    pub(super) fn take_matching(
        &mut self,
        mut matches: impl FnMut(&E) -> bool,
    ) -> Option<(E, Option<U>)> {
        let receipt = match &mut self.receipts {
            Receipts::Exits(rows) => {
                let index = rows.iter().position(matches)?;
                rows.remove(index).map(|event| (event, None))
            }
            Receipts::WithUsage(rows) => {
                let index = rows.iter().position(|(event, _)| matches(event))?;
                rows.remove(index)
            }
        }?;
        self.release_idle_capacity();
        Some(receipt)
    }

    fn release_idle_capacity(&mut self) {
        if !self.active.is_empty() {
            return;
        }
        if self.active.capacity() > IDLE_ROWS {
            self.active = Vec::new();
        }
        fn release<T>(rows: &mut VecDeque<T>) {
            if rows.is_empty() && rows.capacity() > IDLE_ROWS {
                *rows = VecDeque::new();
            }
        }
        match &mut self.receipts {
            Receipts::Exits(rows) => release(rows),
            Receipts::WithUsage(rows) => release(rows),
        }
    }
}
