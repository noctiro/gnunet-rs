//! Route original PEERSTORE replies and local durability events.
mod claims;
pub(super) use claims::{Claims, Remote, ReplayClaimId, Store};

use super::Communicator;
use crate::{
    Activity, HostError,
    history::{HistoryProgress, ReplayHistory},
};
use gnunet_tcp_communicator_core::{
    services::{self, Peerstore},
    session::{Phase, Time},
};
use gnunet_types::Error;
use std::task::{Context, Poll};

pub(super) fn replay_closing(phase: Phase) -> bool {
    matches!(
        phase,
        Phase::Finishing | Phase::Closing | Phase::Detached | Phase::Closed
    )
}

fn record_oldest_failure(first: &mut Option<(u32, Error)>, rid: u32, error: Error) {
    if first.as_ref().is_none_or(|(previous, _)| rid < *previous) {
        *first = Some((rid, error));
    }
}

impl Communicator<'_> {
    pub(super) fn poll_history(
        &mut self,
        cx: &mut Context<'_>,
        ports: &mut impl ReplayHistory,
    ) -> Poll<Result<Activity, HostError>> {
        while let Some(claim) = self.peers.take_replay_close()? {
            self.histories.request_close(claim)?;
        }
        if self.histories.poll_ready(&mut self.peers, ports)? {
            return Poll::Ready(Ok(Activity::Callback));
        }
        match ports.poll_history(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(HistoryProgress::Activity)) => Poll::Ready(Ok(Activity::Callback)),
            Poll::Ready(Ok(HistoryProgress::Retired { task, .. })) => {
                self.histories.retired(task)?;
                Poll::Ready(Ok(Activity::Callback))
            }
        }
    }

    /// Drop only the failed PEERSTORE MQ and fail its original live callbacks once.
    pub fn peerstore_lost(&mut self, time: Time) -> Result<(), Error> {
        if !self.peerstore.online() {
            return Ok(());
        }
        self.peerstore.disconnect();
        let epoch_failure = match self.peerstore_epoch.checked_add(1) {
            Some(epoch) => {
                self.peerstore_epoch = epoch;
                None
            }
            None => {
                self.history_tainted = true;
                Some(Error::Capacity)
            }
        };
        let mut finish_failure = None;
        self.histories.for_each_remote(|task, remote| {
            if let Ok(mut peer) = self.peers.get_mut(task.session().key) {
                let result = match remote {
                    Remote::Scan(ticket) => peer.core.replay_failed(ticket, time),
                    Remote::AwaitStore | Remote::Store(_) => peer.core.finish(time),
                    Remote::Drained => return,
                };
                if let Err(error) = result {
                    peer.core.native_lost();
                    record_oldest_failure(&mut finish_failure, task.scan(), error);
                }
            }
        });
        // A late remote store may still land. Its local durable floor survives.
        let mut store_failure = None;
        self.histories.drain_all(|task, remote| {
            if let Remote::Store(store) = remote
                && !store.canceled
                && let Ok(mut peer) = self.peers.get_mut(task.session().key)
                && let Err(error) = peer.core.replay_stored(store.ticket, false)
            {
                peer.core.native_lost();
                record_oldest_failure(&mut store_failure, task.scan(), error);
            }
        });
        let first =
            epoch_failure.or_else(|| finish_failure.or(store_failure).map(|(_, cause)| cause));
        first.map_or(Ok(()), Err)
    }

    pub(super) fn dispatch_peerstore_reply(&mut self, time: Time) -> Result<bool, Error> {
        let Some(bytes) = self.peerstore.frame() else {
            return Ok(false);
        };
        let epoch = self.peerstore_epoch;
        match Peerstore::decode(bytes)? {
            Peerstore::End(rid, status) => {
                if let Some((task, ticket)) = self.histories.scan(rid, epoch) {
                    let scan = task.scan_id();
                    let mut peer = self.peers.get_mut(task.session().key)?;
                    if status < 0 {
                        peer.core.replay_failed(ticket, time)?;
                        self.histories.drain(scan)?;
                    } else {
                        peer.core.replay_record(ticket, None, time)?;
                        if replay_closing(peer.core.phase()) {
                            self.histories.drain(scan)?;
                        } else {
                            self.histories.end_scan(scan)?;
                        }
                    }
                }
            }
            Peerstore::Stored(rid, status) => {
                if let Some((task, store)) = self.histories.stored(rid, epoch) {
                    let (scan, key) = (task.scan_id(), task.session().key);
                    // Consume the original callback once even if its core rejects it.
                    self.histories.drain(scan)?;
                    let mut peer = self.peers.get_mut(key)?;
                    if !store.canceled
                        && let Err(error) = peer.core.replay_stored(store.ticket, status == 1)
                    {
                        if peer.core.finish(time).is_err() {
                            peer.core.native_lost();
                        }
                        return Err(error);
                    }
                }
            }
            Peerstore::Record(rid, peer, subsystem, key_name, value) => {
                if let Some((task, ticket)) = self.histories.scan(rid, epoch) {
                    if peer != task.peer()
                        || subsystem != services::SUBSYSTEM
                        || key_name != task.kind().key()
                    {
                        return Err(Error::Malformed);
                    }
                    self.peers.get_mut(task.session().key)?.core.replay_record(
                        ticket,
                        Some(value),
                        time,
                    )?;
                }
            }
            Peerstore::Unknown(_) => {}
        }
        self.peerstore.release();
        Ok(true)
    }
}
