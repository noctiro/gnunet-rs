//! Receive credit and reusable storage for one direct-IP socket owner.

use super::{Error, Fault, MAX_DATAGRAM_BYTES};
use std::{cell::RefCell, mem, num::NonZeroUsize, rc::Rc, task::Waker};

// The extra byte exposes oversized datagrams even if the socket clips them.
const EXTENT: usize = MAX_DATAGRAM_BYTES + 1;

enum Storage {
    Open(Vec<u8>),
    Closed,
}

struct State {
    storage: Storage,
    in_use: usize,
    waiting_for_credit: bool,
    waker: Option<Waker>,
}

pub(super) struct ReceivePool {
    limit: NonZeroUsize,
    state: RefCell<State>,
}

impl ReceivePool {
    pub(super) fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            state: RefCell::new(State {
                storage: Storage::Open(Vec::new()),
                in_use: 0,
                waiting_for_credit: false,
                waker: None,
            }),
        }
    }

    pub(super) fn register(&self, waker: &Waker) {
        if self
            .state
            .borrow()
            .waker
            .as_ref()
            .is_some_and(|registered| registered.will_wake(waker))
        {
            return;
        }
        let waker = waker.clone();
        let previous = self.state.borrow_mut().waker.replace(waker);
        drop(previous);
    }

    pub(super) fn wake(&self) {
        let waker = self.state.borrow().waker.clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn ready(&self) -> bool {
        let mut state = self.state.borrow_mut();
        if matches!(state.storage, Storage::Closed) {
            return false;
        }
        if state.in_use == self.limit.get() {
            state.waiting_for_credit = true;
            return false;
        }
        true
    }

    pub(super) fn lease(self: &Rc<Self>) -> Result<ReceiveLease, Error> {
        let mut state = self.state.borrow_mut();
        if state.in_use == self.limit.get() {
            return Err(Fault::NotReady.into());
        }
        let Storage::Open(idle) = &mut state.storage else {
            return Err(Fault::Closed.into());
        };
        let mut bytes = mem::take(idle);
        if bytes.is_empty() {
            bytes
                .try_reserve_exact(EXTENT)
                .map_err(|_| Fault::Capacity)?;
            bytes.resize(EXTENT, 0);
        }
        state.in_use += 1;
        Ok(ReceiveLease {
            pool: Rc::clone(self),
            bytes,
        })
    }

    pub(super) fn stop(&self) {
        let mut state = self.state.borrow_mut();
        state.storage = Storage::Closed;
        state.waiting_for_credit = false;
    }

    pub(super) fn forget_waker(&self) {
        let previous = self.state.borrow_mut().waker.take();
        drop(previous);
    }

    fn release(&self, bytes: &mut Vec<u8>) {
        let waker = {
            let mut state = self.state.borrow_mut();
            state.in_use -= 1;
            let Storage::Open(idle) = &mut state.storage else {
                return;
            };
            if idle.is_empty() {
                *idle = mem::take(bytes);
            }
            if mem::take(&mut state.waiting_for_credit) {
                state.waker.clone()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub(super) struct ReceiveLease {
    pool: Rc<ReceivePool>,
    bytes: Vec<u8>,
}

impl ReceiveLease {
    pub(super) fn belongs_to(&self, pool: &Rc<ReceivePool>) -> bool {
        Rc::ptr_eq(&self.pool, pool)
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn buffer(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Drop for ReceiveLease {
    fn drop(&mut self) {
        self.pool.release(&mut self.bytes);
    }
}
