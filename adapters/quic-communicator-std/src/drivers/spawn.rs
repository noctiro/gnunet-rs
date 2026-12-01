//! The private Quinn runtime transfers a single constructor future to its owner.
use super::Driver;
use crate::socket::{Gate, Socket};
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

    fn take(&self) -> Option<Driver> {
        let handoff = core::mem::replace(&mut *self.lock(), Handoff::Idle);
        match handoff {
            Handoff::Captured(future) => Some(future),
            Handoff::Armed | Handoff::Idle => None,
        }
    }
}

/// Reset the handoff on unwind as well. A captured future can own the same
/// runtime, so move it out before dropping it.
pub(super) struct Capture<'a>(Option<&'a OwnedRuntime>);

impl Capture<'_> {
    pub(super) fn finish(mut self) -> Option<Driver> {
        self.0.take().and_then(OwnedRuntime::take)
    }
}

impl Drop for Capture<'_> {
    fn drop(&mut self) {
        drop(self.0.take().and_then(OwnedRuntime::take));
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

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(Socket::from_std(socket, self.gate.clone())?))
    }

    fn now(&self) -> Instant {
        quinn::TokioRuntime.now()
    }

    #[expect(
        clippy::panic,
        reason = "The pinned private Quinn constructors synchronously spawn once; an unexpected spawn cannot be reported through this infallible trait"
    )]
    fn spawn(&self, future: Driver) {
        let mut handoff = self.lock();
        if !matches!(*handoff, Handoff::Armed) {
            drop(handoff);
            panic!("Quinn spawned a driver outside its reserved constructor handoff");
        }
        *handoff = Handoff::Captured(future);
    }
}
