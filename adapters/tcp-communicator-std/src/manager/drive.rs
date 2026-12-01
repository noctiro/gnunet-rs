//! Fair polling of shared services and ready original peers.

use super::{Activity, Communicator, HostError, OwnedFailure, Progress, ReplayHistory, SessionId};
use gnunet_crypto::Entropy;
use gnunet_tcp_communicator_core::session::Time;
use gnunet_types::Error;
use std::task::{Context, Poll};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Task {
    PeerstoreWrite,
    PeerstoreRead,
    TransportWrite,
    TransportRead,
    Peers,
}

impl Task {
    fn next(self) -> Self {
        match self {
            Self::PeerstoreWrite => Self::PeerstoreRead,
            Self::PeerstoreRead => Self::TransportWrite,
            Self::TransportWrite => Self::TransportRead,
            Self::TransportRead => Self::Peers,
            Self::Peers => Self::PeerstoreWrite,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerTask {
    Connect,
    Read,
    Write,
    Effect,
}

impl PeerTask {
    fn next(self) -> Self {
        match self {
            Self::Connect => Self::Read,
            Self::Read => Self::Write,
            Self::Write => Self::Effect,
            Self::Effect => Self::Connect,
        }
    }
}

pub(super) enum EffectProgress {
    Applied(Activity),
    Deferred,
    Idle,
}

fn report(
    result: Result<Activity, HostError>,
    session: Option<SessionId>,
) -> Result<Progress, OwnedFailure> {
    match result {
        Ok(activity) => Ok(Progress { session, activity }),
        Err(cause) => Err(OwnedFailure { session, cause }),
    }
}

impl Communicator<'_> {
    pub(super) fn expire_peer_deadline(&mut self, time: Time) -> Result<(), OwnedFailure> {
        if let Some((key, cause)) = self.peers.expire_before_io(time.now) {
            return Err(OwnedFailure {
                session: Some(self.id(key)),
                cause,
            });
        }
        Ok(())
    }

    pub(super) fn poll_replay(
        &mut self,
        cx: &mut Context<'_>,
        ports: &mut impl ReplayHistory,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        self.poll_history(cx, ports).map(|r| report(r, None))
    }

    pub(super) fn poll_tasks(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        let start = self.task_cursor;
        let mut task = start;
        loop {
            let result = match task {
                Task::PeerstoreWrite => self
                    .poll_service_tx(cx, time, true)
                    .map(|r| report(r, None)),
                Task::PeerstoreRead => self
                    .poll_service_rx(cx, time, true)
                    .map(|r| report(r, None)),
                Task::TransportWrite => self
                    .poll_service_tx(cx, time, false)
                    .map(|r| report(r, None)),
                Task::TransportRead => self
                    .poll_service_rx(cx, time, false)
                    .map(|r| report(r, None)),
                Task::Peers => self.poll_peers(cx, time, ports, entropy),
            };
            task = task.next();
            if result.is_ready() {
                self.task_cursor = task;
                return result;
            }
            if task == start {
                return Poll::Pending;
            }
        }
    }

    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        self.peers.begin_turn(time.now, cx.waker());
        while let Some(slot) = self.peers.pop_ready() {
            if let Poll::Ready(progress) = self.poll_peer(slot, cx, time, ports, entropy) {
                return Poll::Ready(progress);
            }
        }
        if self.peers.ready_again() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn poll_peer(
        &mut self,
        slot: usize,
        parent: &mut Context<'_>,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        let row = self.peers.ready_row(slot);
        let key = row.key;
        if row
            .peer
            .initial
            .is_some_and(|bounds| bounds.check(time.now).is_err())
        {
            let cause = self.peers.drive_slot(slot).expire_proto();
            self.peers.schedule(slot);
            return Poll::Ready(report(Err(cause), Some(self.id(key))));
        }
        let wake = row.wake.clone();
        let mut native = Context::from_waker(&wake);
        let phase = row.peer.core.phase();
        let first = row.task;
        let mut task = first;
        let mut deferred = false;
        loop {
            let result = match task {
                PeerTask::Connect => self.peers.drive_slot(slot).poll_connect(&mut native),
                PeerTask::Read => self.peers.drive_slot(slot).poll_read(
                    &mut native,
                    &mut self.peer_read,
                    time,
                    entropy,
                ),
                PeerTask::Write => {
                    self.peers
                        .drive_slot(slot)
                        .poll_write(&mut native, time, entropy)
                }
                // The history worker belongs to the shared owner. Its waker
                // must not be associated with the last peer to use that port.
                PeerTask::Effect => match self.admit_effect(parent, ports, slot, time, entropy) {
                    Ok(EffectProgress::Applied(activity)) => Poll::Ready(Ok(activity)),
                    Ok(EffectProgress::Idle) => Poll::Pending,
                    Ok(EffectProgress::Deferred) | Err(HostError::Core(Error::WouldBlock)) => {
                        deferred = true;
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(error)),
                },
            };
            task = task.next();
            if let Poll::Ready(result) = result {
                // QueueAdd commits establishment in the original progress turn.
                if self.peers.ready_row(slot).peer.initial.is_some() {
                    self.peers.drive_slot(slot).settle_proto(time.now);
                }
                self.peers.continue_with(slot, task);
                return Poll::Ready(report(result, Some(self.id(key))));
            }
            if task == first {
                if self.peers.ready_row(slot).peer.core.phase() != phase {
                    // Read/write can expire a timer after this turn's effect
                    // slot. Schedule the resulting cleanup even with no I/O.
                    self.peers.schedule(slot);
                } else {
                    self.peers.trim_idle_storage(slot, &mut self.peer_read);
                    if deferred {
                        self.peers.defer(slot);
                    }
                }
                return Poll::Pending;
            }
        }
    }
}
