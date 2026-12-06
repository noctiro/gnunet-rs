//! Caller-owned Quinn driver futures, with a bounded constructor handoff.
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error;
use quinn::Runtime;
use std::{future::Future, pin::Pin, sync::Arc, task::Context};
use tokio::time::Instant;

mod ready;
mod spawn;
use ready::Ready;
use spawn::OwnedRuntime;

type Driver = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[derive(Clone)]
pub(crate) struct Id {
    domain: Arc<()>,
    slot: PackedSlot,
    serial: u64,
}

impl PartialEq for Id {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.domain, &other.domain)
            && self.slot == other.slot
            && self.serial == other.serial
    }
}
impl Eq for Id {}

impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("QuinnDriver").field(&self.serial).finish()
    }
}

enum State {
    Running {
        future: Driver,
        retire_at: Option<Instant>,
    },
    Done {
        forced: bool,
    },
}

impl State {
    fn finish(&mut self, forced: bool) {
        drop(core::mem::replace(self, Self::Done { forced }));
    }
}

struct Entry {
    serial: u64,
    state: State,
}

/// One endpoint driver plus the configured connection limit. A completed
/// driver occupies its original slot until its application owner retires it.
pub(crate) struct Drivers {
    slots: PackedSlots<Entry>,
    ready: Ready,
    retire_check: Option<Instant>,
    runtime: Arc<OwnedRuntime>,
    domain: Arc<()>,
    next: u64,
    stopped: bool,
}

impl Drivers {
    pub(crate) fn new(connections: usize, gate: Arc<crate::socket::Gate>) -> Result<Self, Error> {
        if connections == 0 || connections > usize::from(u16::MAX) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            slots: PackedSlots::new(connections + 1)?,
            ready: Ready::new(),
            retire_check: None,
            runtime: Arc::new(OwnedRuntime::new(gate)),
            domain: Arc::new(()),
            next: 0,
            stopped: false,
        })
    }

    /// Prepare capacity before entering a native constructor. The borrow keeps
    /// that capacity exclusive until the admission is used or dropped.
    pub(crate) fn reserve(&mut self) -> Result<Admission<'_>, Error> {
        if self.stopped {
            return Err(Error::Closed);
        }
        let serial = self.next.checked_add(1).ok_or(Error::Overflow)?;
        self.slots.reserve_slot()?;
        self.next = serial;
        Ok(Admission {
            owner: self,
            serial,
        })
    }

    /// Skip idle backend turns. A wake drives each original future at most
    /// once, and an expired retirement needs no wake from the driver itself.
    pub(crate) fn poll_turn<E>(
        &mut self,
        cx: &mut Context<'_>,
        mut guard: impl FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        let mut progress = self.expire_due(&mut guard)?;
        let Some(waker) = self.ready.begin(cx.waker()) else {
            // Check the original source even when there's no backend I/O.
            if !progress {
                guard()?;
            }
            return Ok(progress);
        };
        // The shared UDP socket keeps a single write registration. All of
        // these futures use the same stable waker for the life of the pool.
        let mut cx = Context::from_waker(waker);
        for entry in self.slots.values_mut() {
            let State::Running { future, retire_at } = &mut entry.state else {
                continue;
            };
            if let Err(error) = guard() {
                self.ready.request();
                return Err(error);
            }
            let forced = retire_at.is_some_and(|at| Instant::now() >= at);
            if forced || future.as_mut().poll(&mut cx).is_ready() {
                entry.state.finish(forced);
                progress = true;
            }
        }
        Ok(progress)
    }

    fn expire_due<E>(&mut self, guard: &mut impl FnMut() -> Result<(), E>) -> Result<bool, E> {
        let Some(check) = self.retire_check else {
            return Ok(false);
        };
        let now = Instant::now();
        if check > now {
            return Ok(false);
        }
        // A driver that ends early can leave an obsolete check. Refresh it at
        // the original time instead of scanning sleepers on every caller turn.
        let mut next = None::<Instant>;
        let mut progress = false;
        for entry in self.slots.values_mut() {
            let State::Running {
                retire_at: Some(at),
                ..
            } = entry.state
            else {
                continue;
            };
            if at <= now {
                guard()?;
                entry.state.finish(true);
                progress = true;
            } else {
                next = Some(next.map_or(at, |other| other.min(at)));
            }
        }
        self.retire_check = next;
        Ok(progress)
    }

    fn entry(&self, id: &Id) -> Result<&Entry, Error> {
        if !Arc::ptr_eq(&id.domain, &self.domain) {
            return Err(Error::Stale);
        }
        self.slots
            .get(id.slot)
            .filter(|entry| entry.serial == id.serial)
            .ok_or(Error::Stale)
    }

    fn entry_mut(&mut self, id: &Id) -> Result<&mut Entry, Error> {
        if !Arc::ptr_eq(&id.domain, &self.domain) {
            return Err(Error::Stale);
        }
        self.slots
            .get_mut(id.slot)
            .filter(|entry| entry.serial == id.serial)
            .ok_or(Error::Stale)
    }

    pub(crate) fn done(&self, id: &Id) -> Result<bool, Error> {
        Ok(matches!(self.entry(id)?.state, State::Done { .. }))
    }

    pub(crate) fn retire_done(&mut self, id: &Id) -> Result<(), Error> {
        if !self.done(id)? {
            return Err(Error::NotReady);
        }
        self.slots
            .remove_retaining_initial_capacity(id.slot)
            .ok_or(Error::Stale)?;
        self.slots.reclaim_sparse_capacity();
        Ok(())
    }

    pub(crate) fn retire_at(&mut self, id: &Id, at: Instant) -> Result<(), Error> {
        if let State::Running { retire_at, .. } = &mut self.entry_mut(id)?.state {
            *retire_at = Some(retire_at.map_or(at, |old| old.min(at)));
            self.retire_check = Some(self.retire_check.map_or(at, |old| old.min(at)));
        }
        Ok(())
    }

    pub(crate) fn was_canceled(&self, id: &Id) -> Result<bool, Error> {
        match self.entry(id)?.state {
            State::Done { forced } => Ok(forced),
            State::Running { .. } => Err(Error::NotReady),
        }
    }

    pub(crate) fn stop_admission(&mut self) {
        self.stopped = true;
    }

    /// Force-drop the exact connection future and retain its retirement fact.
    pub(crate) fn cancel(&mut self, id: &Id) -> Result<bool, Error> {
        let entry = self.entry_mut(id)?;
        if matches!(entry.state, State::Done { .. }) {
            return Ok(false);
        }
        entry.state.finish(true);
        Ok(true)
    }

    pub(crate) fn is_quiescent(&self) -> bool {
        self.slots
            .values()
            .all(|entry| matches!(entry.state, State::Done { .. }))
    }

    #[cfg(test)]
    pub(crate) fn retained(&self) -> usize {
        self.slots.len()
    }

    /// Drop every original future after the endpoint closes. Count only futures
    /// that still existed at teardown.
    pub(crate) fn force_drop(&mut self) -> usize {
        self.stop_admission();
        let forced = self
            .slots
            .values()
            .filter(|entry| matches!(entry.state, State::Running { .. }))
            .count();
        self.ready.close();
        self.slots.clear();
        forced
    }
}

impl Drop for Drivers {
    fn drop(&mut self) {
        self.runtime.close();
        self.ready.close();
    }
}

pub(crate) struct Admission<'a> {
    owner: &'a mut Drivers,
    serial: u64,
}

impl Admission<'_> {
    /// Capture the single synchronous spawn from a private Quinn constructor.
    pub(crate) fn construct<T, E>(
        self,
        constructor: impl FnOnce(Arc<dyn Runtime>) -> Result<T, E>,
    ) -> Result<(Id, T), Construct<E, T>> {
        let capture = self.owner.runtime.capture().map_err(Construct::Protocol)?;
        let result = constructor(self.owner.runtime.clone());
        let Some(future) = capture.finish().map_err(Construct::Protocol)? else {
            return match result {
                Err(error) => Err(Construct::Backend(error)),
                Ok(value) => Err(Construct::MissingDriver(value)),
            };
        };
        let slot = self
            .owner
            .slots
            .insert_reserved(Entry {
                serial: self.serial,
                state: State::Running {
                    future,
                    retire_at: None,
                },
            })
            .map_err(|rejected| Construct::Protocol(rejected.reason))?;
        self.owner.ready.request();
        let id = Id {
            domain: self.owner.domain.clone(),
            slot,
            serial: self.serial,
        };
        match result {
            Ok(value) => Ok((id, value)),
            Err(error) => Err(Construct::Spawned { error, id }),
        }
    }
}

pub(crate) enum Construct<E, T = ()> {
    Protocol(Error),
    Backend(E),
    MissingDriver(T),
    Spawned { error: E, id: Id },
}

#[cfg(test)]
mod tests;
