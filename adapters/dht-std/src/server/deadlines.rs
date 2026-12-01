//! Native deadline metadata and one wake per class of core-owned work.

use super::{Error, Fault, Job, NativePeer, PutId};
use crate::budget::Targets;
use std::{collections::VecDeque, future::Future, pin::Pin, task::Context};
use tokio::time::{Instant, Sleep};

#[cfg(test)]
mod tests;

pub(super) struct NativeJob<'id> {
    pub(super) job: Job<'id>,
    pub(super) bound: Targets,
    pub(super) cancelled: bool,
    pub(super) target: Option<NativePeer<'id>>,
}

pub(super) struct NativePut<'id> {
    pub(super) put: PutId<'id>,
    pub(super) bound: Targets,
}

pub(super) trait Key: Copy + Eq {
    fn serial(self) -> u64;
}

impl Key for Job<'_> {
    fn serial(self) -> u64 {
        self.diagnostic()
    }
}

impl Key for PutId<'_> {
    fn serial(self) -> u64 {
        self.diagnostic()
    }
}

pub(super) trait Record {
    type Key: Key;

    fn key(&self) -> Self::Key;
    fn armed_until(&self) -> Option<Instant>;
}

impl<'id> Record for NativeJob<'id> {
    type Key = Job<'id>;

    fn key(&self) -> Self::Key {
        self.job
    }

    fn armed_until(&self) -> Option<Instant> {
        (!self.cancelled).then_some(self.bound.hard)
    }
}

impl<'id> Record for NativePut<'id> {
    type Key = PutId<'id>;

    fn key(&self) -> Self::Key {
        self.put
    }

    fn armed_until(&self) -> Option<Instant> {
        Some(self.bound.hard)
    }
}

#[derive(Clone, Copy)]
struct Minimum {
    at: Instant,
    count: usize,
}

impl Minimum {
    fn new(at: Instant) -> Self {
        Self { at, count: 1 }
    }

    fn include(&mut self, at: Instant) {
        if at < self.at {
            *self = Self::new(at);
        } else if at == self.at {
            self.count += 1;
        }
    }
}

#[derive(Clone, Copy)]
enum Order {
    // Removal and disarming cannot reorder live deadlines. Keep the most
    // recently observed deadline as a conservative upper bound for appends.
    Serial(Option<Instant>),
    Mixed(Minimum),
    Rescan,
}

impl Default for Order {
    fn default() -> Self {
        Self::Serial(None)
    }
}

impl Order {
    fn add(&mut self, at: Instant) {
        match self {
            Self::Serial(last) if last.is_some_and(|last| at < last) => *self = Self::Rescan,
            Self::Serial(last) => *last = Some(at),
            Self::Mixed(minimum) => minimum.include(at),
            Self::Rescan => {}
        }
    }

    fn remove(&mut self, at: Instant) {
        if let Self::Mixed(minimum) = self
            && at == minimum.at
        {
            minimum.count -= 1;
            if minimum.count == 0 {
                *self = Self::Rescan;
            }
        }
    }
}

#[derive(Default)]
struct Wake {
    order: Order,
    alarm: Alarm,
}

#[derive(Default)]
pub(super) struct Alarm(Option<Pin<Box<Sleep>>>);

impl Alarm {
    pub(super) fn poll(&mut self, cx: &mut Context<'_>, at: Option<Instant>) -> Option<Instant> {
        let Some(at) = at else {
            self.0 = None;
            return None;
        };
        let now = Instant::now();
        if now >= at {
            return Some(now);
        }
        let alarm = self
            .0
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if alarm.deadline() != at {
            alarm.as_mut().reset(at);
        }
        if alarm.as_mut().poll(cx).is_pending() {
            return None;
        }
        let now = Instant::now();
        if now < at {
            cx.waker().wake_by_ref();
            return None;
        }
        Some(now)
    }
}

pub(super) struct Ledger<R> {
    rows: VecDeque<R>,
    limit: usize,
    wake: Wake,
}

impl<R: Record> Ledger<R> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        let mut rows = VecDeque::new();
        rows.try_reserve_exact(limit).map_err(|_| Fault::Capacity)?;
        Ok(Self {
            rows,
            limit,
            wake: Wake::default(),
        })
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
        self.wake = Wake::default();
    }

    fn index(&self, key: R::Key) -> Result<usize, Error> {
        let serial = key.serial();
        let index = if self
            .rows
            .front()
            .is_some_and(|row| row.key().serial() == serial)
        {
            0
        } else if self
            .rows
            .back()
            .is_some_and(|row| row.key().serial() == serial)
        {
            self.rows.len() - 1
        } else {
            self.rows
                .binary_search_by_key(&serial, |row| row.key().serial())
                .map_err(|_| Fault::Stale)?
        };
        if self.rows[index].key() != key {
            return Err(Fault::InvalidInput.into());
        }
        Ok(index)
    }

    pub(super) fn get(&self, key: R::Key) -> Result<&R, Error> {
        Ok(&self.rows[self.index(key)?])
    }

    #[cfg(test)]
    pub(super) fn rows(&self) -> &VecDeque<R> {
        &self.rows
    }

    pub(super) fn remove(&mut self, key: R::Key) {
        if let Ok(index) = self.index(key)
            && let Some(row) = self.rows.remove(index)
        {
            if let Some(at) = row.armed_until() {
                self.wake.order.remove(at);
            }
            if self.rows.is_empty() {
                self.wake.order = Order::default();
            }
        }
    }

    /// Core only removes keys or appends newer ones. An unchanged tail token
    /// at the same rank proves the captured prefix survived; otherwise merge
    /// both ordered streams to keep only the surviving captured records.
    pub(super) fn retain_live(&mut self, live: impl ExactSizeIterator<Item = R::Key> + Clone) {
        let Some(last) = self.rows.back() else {
            return;
        };
        if live.clone().nth(self.rows.len() - 1) == Some(last.key()) {
            return;
        }
        let mut live = live.peekable();
        self.rows.retain(|row| {
            let key = row.key();
            while live.next_if(|new| new.serial() < key.serial()).is_some() {}
            if live.next_if_eq(&key).is_some() {
                return true;
            }
            if let Some(at) = row.armed_until() {
                self.wake.order.remove(at);
            }
            false
        });
        if self.rows.is_empty() {
            self.wake.order = Order::default();
        }
    }

    pub(super) fn sync<I: ExactSizeIterator + Clone>(
        &mut self,
        live: I,
        key: impl Fn(I::Item) -> R::Key + Copy,
        mut capture: impl FnMut(I::Item) -> Result<R, Error>,
    ) -> Result<(), Error> {
        if live.len() > self.limit {
            return Err(Fault::Capacity.into());
        }
        self.retain_live(live.clone().map(key));
        if self.rows.len() == live.len() {
            return Ok(());
        }
        for info in live.skip(self.rows.len()) {
            let row = capture(info)?;
            debug_assert!(
                self.rows
                    .back()
                    .is_none_or(|last| last.key().serial() < row.key().serial())
            );
            if let Some(at) = row.armed_until() {
                self.wake.order.add(at);
            }
            self.rows.push_back(row);
        }
        Ok(())
    }

    /// A single future wake watches the minimum. Once due, preserve original
    /// serial order when choosing among the operations whose bounds elapsed.
    pub(super) fn poll_due(&mut self, cx: &mut Context<'_>) -> Option<R::Key> {
        let first = match self.wake.order {
            Order::Serial(_) => {
                let first = self
                    .rows
                    .iter()
                    .find_map(|row| row.armed_until().map(|at| (row.key(), at)));
                return self
                    .wake
                    .alarm
                    .poll(cx, first.map(|(_, at)| at))
                    .and(first.map(|(key, _)| key));
            }
            Order::Mixed(minimum) => Some(minimum.at),
            Order::Rescan => {
                let now = Instant::now();
                let mut minimum: Option<Minimum> = None;
                let mut last = None;
                let mut serial = true;
                for row in &self.rows {
                    if let Some(at) = row.armed_until() {
                        // Drain already due work in serial order before
                        // spending another pass rebuilding the minimum.
                        if at <= now {
                            return Some(row.key());
                        }
                        serial &= last.is_none_or(|last| last <= at);
                        last = Some(at);
                        if let Some(minimum) = minimum.as_mut() {
                            minimum.include(at);
                        } else {
                            minimum = Some(Minimum::new(at));
                        }
                    }
                }
                self.wake.order = match minimum {
                    Some(minimum) if !serial => Order::Mixed(minimum),
                    _ => Order::Serial(last),
                };
                minimum.map(|minimum| minimum.at)
            }
        };
        let now = self.wake.alarm.poll(cx, first)?;
        self.rows
            .iter()
            .find_map(|row| row.armed_until().filter(|&at| at <= now).map(|_| row.key()))
    }

    pub(super) fn register_wake(&mut self, cx: &mut Context<'_>) {
        if self.poll_due(cx).is_some() {
            cx.waker().wake_by_ref();
        }
    }
}

impl<'id> Ledger<NativeJob<'id>> {
    pub(super) fn bind(&mut self, key: Job<'id>, target: NativePeer<'id>) -> Result<(), Error> {
        let index = self.index(key)?;
        self.rows[index].target = Some(target);
        Ok(())
    }

    pub(super) fn disarm(&mut self, key: Job<'id>) {
        if let Ok(index) = self.index(key) {
            let row = &mut self.rows[index];
            if let Some(at) = row.armed_until() {
                row.cancelled = true;
                self.wake.order.remove(at);
            }
        }
    }

    pub(super) fn disarm_where(
        &mut self,
        mut disarm: impl FnMut(&NativeJob<'id>) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        for row in &mut self.rows {
            if let Some(at) = row.armed_until()
                && disarm(row)?
            {
                row.cancelled = true;
                self.wake.order.remove(at);
            }
        }
        Ok(())
    }
}
