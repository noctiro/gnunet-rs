//! Replay-backed host drivers for the communicator tests.

use super::history::MemoryHistory;
use gnunet_service_runtime::connection::Connection;
use gnunet_tcp_communicator_core::session::{Session, Time};
use gnunet_tcp_communicator_host::{
    self as host, Capacity, Clock, HostError, ManagerCapacity, ServiceConnections,
    history::{HistoryProgress, ReplayHistory, ReplayTask},
};
use gnunet_types::{Entropy, Error};
use std::{
    ops::{Deref, DerefMut},
    task::{Context, Poll},
};

struct Combined<'a, C> {
    clock: &'a mut C,
    history: &'a mut MemoryHistory,
}
impl<C: Clock> Clock for Combined<'_, C> {
    fn read(&mut self) -> Result<Time, Error> {
        self.clock.read()
    }
    fn revision(&self) -> u64 {
        self.clock.revision()
    }
    fn poll_change(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.clock.poll_change(cx)
    }
}
impl<C> ReplayHistory for Combined<'_, C> {
    fn local_floor(&mut self, t: &ReplayTask) -> Result<Option<u64>, Error> {
        self.history.local_floor(t)
    }
    fn poll_store(
        &mut self,
        cx: &mut Context<'_>,
        t: &ReplayTask,
        s: u64,
    ) -> Poll<Result<(), Error>> {
        self.history.poll_store(cx, t, s)
    }
    fn store_admitted(&mut self, t: &ReplayTask, s: u64) {
        self.history.store_admitted(t, s)
    }
    fn retire_history(&mut self, t: &ReplayTask) -> Result<(), Error> {
        self.history.retire_history(t)
    }
    fn poll_history(&mut self, cx: &mut Context<'_>) -> Poll<Result<HistoryProgress, Error>> {
        self.history.poll_history(cx)
    }
}
pub struct Communicator<'a> {
    inner: host::Communicator<'a>,
    history: MemoryHistory,
}
impl<'a> Communicator<'a> {
    pub fn new(
        services: ServiceConnections,
        capacity: Capacity,
        manager: ManagerCapacity,
    ) -> Result<Self, HostError> {
        let history = MemoryHistory::new()?;
        Ok(Self {
            inner: host::Communicator::new(services, capacity, manager)?,
            history,
        })
    }
    pub fn into_inner(self) -> host::Communicator<'a> {
        self.inner
    }
    pub async fn step(
        &mut self,
        time: Time,
        rng: &mut impl Entropy,
    ) -> Result<host::Progress, HostError> {
        self.inner.step(time, &mut self.history, rng).await
    }
    pub async fn drive(
        &mut self,
        clock: &mut impl Clock,
        rng: &mut impl Entropy,
    ) -> Result<host::Progress, HostError> {
        let mut ports = Combined {
            clock,
            history: &mut self.history,
        };
        self.inner.drive(&mut ports, rng).await
    }
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        rng: &mut impl Entropy,
    ) -> Poll<Result<host::Progress, HostError>> {
        self.inner.poll_step(cx, time, &mut self.history, rng)
    }
}
impl<'a> Deref for Communicator<'a> {
    type Target = host::Communicator<'a>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl DerefMut for Communicator<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
pub struct Driver<'a> {
    inner: Communicator<'a>,
    session: host::SessionId,
}
impl<'a> Driver<'a> {
    pub fn new(
        core: Session<'a>,
        peer: Connection,
        services: ServiceConnections,
        capacity: Capacity,
        address: &[u8],
        network: u32,
    ) -> Result<Self, HostError> {
        let mut inner = Communicator::new(
            services,
            capacity,
            ManagerCapacity {
                sessions: 1,
                pending_sends: 1,
                commands: 1,
            },
        )?;
        let session = inner
            .admit(Box::new(core), peer, address, network)
            .map_err(|rejected| rejected.reason)?;
        Ok(Self { inner, session })
    }
    pub fn core(&self) -> Result<&Session<'a>, Error> {
        self.inner.core(&self.session)
    }
}
impl<'a> Deref for Driver<'a> {
    type Target = Communicator<'a>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl DerefMut for Driver<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
