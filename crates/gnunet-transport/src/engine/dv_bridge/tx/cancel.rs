//! Synchronous cancellation of fully located, never-native original chunks.
use super::*;

/// Read-only view of the actual immutable frame held by the native owner.
/// Constructing this view alone does not prove that a frame is unqueued; the
/// caller must first exclude native tags for this original transfer.
pub struct StagedSend<'a> {
    /// Original physical communicator MQ, not a peer-selected replacement.
    pub owner: &'a ClientId,
    /// Same Engine-branded chunk recognized while its ledger remains live.
    pub send: &'a SendId,
    /// Actual complete held1209 bytes; neither copied nor regenerated.
    pub bytes: &'a [u8],
}

/// Actual local cancellation boundary, without a wire CANCEL or delivery ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferCancellation {
    /// All original chunks were located before native admission and removed.
    Unsent {
        /// Caller must synchronously drop its SAME supplied pending frame.
        /// No fallible work or native IO may intervene after this result.
        pending: bool,
    },
    /// Native admission/exposure or an unlocated original prevents a local
    /// rollback. Nothing changed; retire the original physical source instead.
    NeedsRetirement,
}

struct Plan {
    transfer: usize,
    job_index: Option<usize>,
    charge: usize,
    peer: PeerId,
    pending: bool,
    route: Option<(usize, u64, u64)>,
}
fn frame_matches(queue: &DirectQueue, mid: [u8; 8], owner: &ClientId, bytes: &[u8]) -> bool {
    SendFrame::decode(bytes).is_some_and(|frame| frame.mid == mid && frame.matches(owner, queue))
}
fn attempt_matches(peers: &Peers, queue: &DirectQueue, key: &AttemptKey) -> bool {
    key.route == queue.route && key.matches_queue(peers, &queue.owner, queue.peer, queue.queue)
}
impl Engine {
    fn dv_cancel_plan(
        &self,
        id: &TransferId,
        pending: Option<&StagedSend<'_>>,
    ) -> Result<Option<Plan>, Error> {
        let transfer = self
            .dv_bridge
            .tx
            .transfers
            .position(id)
            .ok_or(Error::Stale)?;
        let t = &self.dv_bridge.tx.transfers[transfer];
        if !t.can_cancel_staged() {
            return Ok(None);
        }
        let mut held = false;
        let mut refundable = 0u64;
        let mut inflight = 0u64;
        for (mid, row) in self
            .dv_bridge
            .sends
            .iter()
            .filter(|(_, row)| row.belongs(id.job))
        {
            if row.state.ipc_exposed || row.state.ipc_written || row.state.packet.is_some() {
                return Ok(None);
            }
            let output_count = self
                .output
                .iter()
                .filter(|output| {
                    matches!(output, Output::Frame { client, bytes }
                        if frame_matches(&t.queue, mid, client, bytes))
                })
                .count();
            let held_count = if let Some(pending) = pending {
                let same_id =
                    pending.send.mid == mid && Arc::ptr_eq(&pending.send.instance, &self.instance);
                let same_frame = frame_matches(&t.queue, mid, pending.owner, pending.bytes);
                if same_id != same_frame {
                    return Ok(None);
                }
                usize::from(same_id)
            } else {
                0
            };
            if output_count.checked_add(held_count) != Some(1) {
                return Ok(None);
            }
            held |= held_count != 0;
            refundable = refundable
                .checked_add(u64::from(row.queue_debit))
                .ok_or(Error::Overflow)?;
            if let Some(original) = self.callbacks.lookup(mid) {
                if !attempt_matches(&self.peers, &t.queue, original.key()) {
                    return Ok(None);
                }
                if let LocatedAttempt::Active(_, attempt) = original
                    && !attempt.retired
                {
                    inflight = inflight.checked_add(1).ok_or(Error::Overflow)?;
                }
            }
        }
        // Every chunk above belongs to this one original route generation.
        // Keep its checked update in the stack plan; do not scan every other
        // route or repeat the send/attempt joins during the commit.
        let route = if let Some(index) = self.routes.position(t.queue.route) {
            let route = &self.routes[index];
            if route.owner != t.queue.owner
                || route.description.peer != t.queue.peer
                || route.description.id != t.queue.queue
            {
                return Ok(None);
            }
            route
                .inflight
                .checked_sub(inflight)
                .ok_or(Error::Overflow)?;
            let refundable = if route.unlimited { 0 } else { refundable };
            route
                .available
                .checked_add(refundable)
                .ok_or(Error::Overflow)?;
            Some((index, refundable, inflight))
        } else {
            None
        };
        let job_index = self.jobs.position(id.job);
        let charge = job_index.map_or(0, |index| self.jobs[index].charge());
        self.buffered_other
            .checked_sub(charge)
            .ok_or(Error::Overflow)?;
        Ok(Some(Plan {
            transfer,
            job_index,
            charge,
            peer: t.queue.peer,
            pending: held,
            route,
        }))
    }

    /// Cancel only completely located original chunks before native admission.
    /// The caller excludes its actual native tags first, supplies its real held
    /// frame, and drops that SAME frame synchronously after `pending: true`.
    /// Every rejection leaves all protocol owners and counters unchanged.
    pub fn dv_cancel_pre_native_transfer(
        &mut self,
        id: &TransferId,
        pending: Option<StagedSend<'_>>,
    ) -> Result<TransferCancellation, Error> {
        let Some(plan) = self.dv_cancel_plan(id, pending.as_ref())? else {
            return Ok(TransferCancellation::NeedsRetirement);
        };
        // All checked arithmetic and ownership validation preceded mutation.
        // An expired attempt already left inflight. A removed original route
        // cannot transfer its old grant to a replacement with the same qid.
        if let Some((index, refundable, inflight)) = plan.route {
            let route = &mut self.routes[index];
            route.inflight -= inflight;
            route.available += refundable;
        }
        let sends = &self.dv_bridge.sends;
        let queue = &self.dv_bridge.tx.transfers[plan.transfer].queue;
        self.output.retain(|output| {
            !matches!(output, Output::Frame { client, bytes }
                if SendFrame::decode(bytes).is_some_and(|frame| {
                    frame.matches(client, queue) && sends.get(frame.mid).is_some_and(|row| row.belongs(id.job))
                }))
        });
        self.callbacks.forget(|key| {
            attempt_matches(&self.peers, queue, key)
                && sends
                    .get(key.message_id)
                    .is_some_and(|row| row.belongs(id.job))
        });
        let removed = self.dv_bridge.sends.retain_mut(|row| !row.belongs(id.job));
        self.dv_bridge.tx.transfers[plan.transfer].cancel_staged(removed);
        self.dv_bridge.release_send_storage();
        self.buffered_other -= plan.charge;
        self.remote_acks.remove_job(id.job);
        if let Some(job) = plan.job_index.and_then(|index| self.jobs.remove(index)) {
            self.dv_bridge.job_retired(&job);
        }
        if let Some(peer) = self.peers.find_mut(plan.peer) {
            // The historical sent counter may already be in an immutable FLOW
            // frame. Never subtract it or invent receive/ACK coverage; the real
            // FLOW loss correction restores the original peer's usable window.
            peer.flow_dirty = true;
            peer.flow_next = peer.flow_next.min(self.last_monotonic);
        }
        Ok(TransferCancellation::Unsent {
            pending: plan.pending,
        })
    }
}

#[cfg(test)]
mod tests;
