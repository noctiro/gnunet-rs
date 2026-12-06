//! The private Quinn runtime transfers a single constructor future to its owner.
use super::Driver;
use crate::socket::Gate;
use gnunet_types::Error;
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

enum Handoff {
    Idle,
    Armed,
    Captured(Driver),
    Conflict([Driver; 2]),
}

pub(super) struct OwnedRuntime {
    handoff: Mutex<Handoff>,
    gate: Arc<Gate>,
}

impl OwnedRuntime {
    pub(super) fn new(gate: Arc<Gate>) -> Self {
        Self {
            handoff: Mutex::new(Handoff::Idle),
            gate,
        }
    }

    pub(super) fn close(&self) {
        self.gate.close();
    }

    pub(super) fn capture(&self) -> Result<Capture<'_>, Error> {
        let mut handoff = self.lock();
        if !matches!(*handoff, Handoff::Idle) {
            return Err(Error::Conflict);
        }
        *handoff = Handoff::Armed;
        Ok(Capture(Some(self)))
    }

    fn lock(&self) -> MutexGuard<'_, Handoff> {
        self.handoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn take(&self) -> Handoff {
        core::mem::replace(&mut *self.lock(), Handoff::Idle)
    }
}

/// Reset the handoff on unwind as well. A captured future can own the same
/// runtime, so move it out before dropping it.
pub(super) struct Capture<'a>(Option<&'a OwnedRuntime>);

impl Capture<'_> {
    pub(super) fn finish(mut self) -> Result<Option<Driver>, Error> {
        match self.0.take().map(OwnedRuntime::take) {
            Some(Handoff::Captured(future)) => Ok(Some(future)),
            Some(Handoff::Conflict(drivers)) => {
                drop(drivers);
                Err(Error::Conflict)
            }
            Some(Handoff::Armed | Handoff::Idle) | None => Ok(None),
        }
    }
}

impl Drop for Capture<'_> {
    fn drop(&mut self) {
        drop(self.0.take().map(OwnedRuntime::take));
    }
}

impl std::fmt::Debug for OwnedRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedQuinnRuntime").finish_non_exhaustive()
    }
}

impl Runtime for OwnedRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }

    fn wrap_udp_socket(&self, _socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        // The endpoint supplies its checked original socket at construction.
        // This runtime cannot infer a route policy for a replacement socket.
        Err(io::ErrorKind::Unsupported.into())
    }

    fn now(&self) -> Instant {
        quinn::TokioRuntime.now()
    }

    #[expect(
        clippy::panic,
        reason = "A spawn outside a private Quinn constructor has no admission to report the failure to"
    )]
    fn spawn(&self, future: Driver) {
        let mut handoff = self.lock();
        match core::mem::replace(&mut *handoff, Handoff::Idle) {
            Handoff::Idle => {
                drop(handoff);
                panic!("Quinn spawned a driver outside its reserved constructor handoff");
            }
            Handoff::Armed => *handoff = Handoff::Captured(future),
            Handoff::Captured(first) => {
                // Quinn may still hold constructor locks. Defer both drops
                // until the constructor returns and the handoff is reset.
                *handoff = Handoff::Conflict([first, future]);
            }
            conflict @ Handoff::Conflict(_) => {
                *handoff = conflict;
                drop(handoff);
                drop(future);
            }
        }
    }
}
