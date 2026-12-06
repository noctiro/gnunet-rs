//! Shared Job/Flow/reliability packet attempts. These are local branded leases,
//! not new wire messages, a second Flow, or proof constructors.
use super::paths::PathKey;
use super::sends::ChunkBinding;
use super::*;
use crate::outbound::RecordId;
use core::num::{NonZeroU64, NonZeroUsize};
use gnunet_wire::official::FrameBuffer;
mod cancel;
pub use cancel::{StagedSend, TransferCancellation};
mod transfers;
use transfers::{Transfer, Transfers};
mod virtual_queue;
use virtual_queue::{
    Admission as VirtualAdmission, Insertion as VirtualInsertion, Key as VirtualKey,
    Queue as VirtualQueue,
};

#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod order_tests;

/// One original common-transmit inner packet attempt. It is moved into actual
/// Actor J; retries of a remote ACK create a new attempt with the same inner
/// UUID/span, and must obtain a fresh actual BOX nonce.
#[derive(Debug)]
pub struct VirtualAttempt {
    id: VirtualId,
    claim: u64,
}
/// Read-only identity does not release the original actor/Engine debt.
#[derive(Clone, Debug)]
pub struct VirtualId {
    instance: Arc<()>,
    key: VirtualKey,
}
impl PartialEq for VirtualId {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && Arc::ptr_eq(&self.instance, &other.instance)
    }
}
impl Eq for VirtualId {}

impl VirtualAttempt {
    /// Exact original typed local attempt identity.
    pub fn id(&self) -> VirtualId {
        self.id.clone()
    }
}
/// Original common-transmit packet, borrowed until actual Actor admission.
pub struct VirtualPacket<'a> {
    instance: &'a Arc<()>,
    key: VirtualKey,
    path_key: PathKey,
    /// Original final peer Flow identity.
    pub target: PeerId,
    /// Original local submitter, distinct from the DV source and remote peer.
    /// This opaque identity is preserved after the first CORE credit returns.
    pub origin: Option<&'a ClientId>,
    /// Complete existing Fragment/Reliable/Flow/application frame.
    pub bytes: &'a [u8],
    /// Existing original control-window policy.
    pub without_fc: bool,
    /// Original scheduling deadline in Engine coordinates.
    pub until: MonoInstant,
}
impl VirtualPacket<'_> {
    /// Retain the exact local attempt identity beyond this packet borrow.
    pub fn id(&self) -> VirtualId {
        VirtualId {
            instance: self.instance.clone(),
            key: self.key,
        }
    }

    /// Retain the installed path generation preflighted by the original Job.
    pub fn path(&self) -> PathId {
        self.path_key.branded(self.instance)
    }
}
impl core::fmt::Debug for VirtualPacket<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtualPacket")
            .field("key", &self.key)
            .field("len", &self.bytes.len())
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}
/// Original actor output carried by a common direct Job, possibly fragmented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferId {
    source: Source,
    job: u64,
}
/// Original local transfer disposition. Whole original logical bytes may span
/// several real fragments; Written describes successful local communicator
/// SEND_ACK1210 callbacks for all of them, not remote delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferOutcome {
    /// Every original byte span received a successful local communicator
    /// SEND_ACK1210 callback. This is not a remote acknowledgement.
    Written,
    /// The original common Job ended before any actual native queue admission.
    Unsent,
    /// The original Job retired without sending the complete logical message.
    /// Every chunk that actually existed has a known local disposition; the
    /// original physical MQ remains usable. This is not complete delivery.
    Incomplete,
    /// An original local SEND_ACK1210 callback reported this failure code.
    Failed(u32),
    /// The original physical MQ closed before all spans had a known result.
    SourceLost,
}
/// Actual original common-Job/native facts, never remote processing assurance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferState {
    /// At least one original1209 fragment actually entered its physical MQ.
    pub queued: bool,
    /// Actual positive bytes on the original physical IPC source.
    pub exposed: bool,
    /// Original terminal local disposition. Unknown native chunks retain None.
    pub outcome: Option<TransferOutcome>,
    /// Original reliable Job still owns retries/ACK debt after local full write.
    pub job_pending: bool,
}
/// Read-only labels of an original retained common Job. A serial is diagnostic
/// metadata and cannot recreate a Job, native callback or submission authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobDiagnostic {
    /// Original Engine-local common Job serial.
    pub serial: u64,
    /// Original immutable message extent in bytes, excluding carrier headers.
    pub bytes: usize,
    /// Bytes already staged on their first pass; this is not write coverage.
    pub fresh_offset: usize,
    /// The original unfragmented body was staged on its first pass.
    pub whole_sent: bool,
    /// Original monotonic expiry in Engine microseconds, never recomputed here.
    pub expires: u64,
    /// Retained original preflight refusal, if any.
    pub deferred: Option<Error>,
}
/// Current records of the exact original physical queue generation, if retained.
/// These observations neither reserve a packet grant nor revalidate a route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueDiagnostic {
    /// Remaining original local packet grant; unlimited is reported separately.
    pub available: u64,
    /// This queue actually advertised an unlimited packet grant.
    pub unlimited: bool,
    /// Original local attempts still counted in flight on this generation.
    pub inflight: u64,
    /// Advertised complete network-frame extent in bytes.
    pub mtu: u32,
    /// Original validated-route expiry in Engine monotonic microseconds.
    pub valid_until: u64,
}
/// Current per-peer FLOW counters, without granting or consuming window space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowDiagnostic {
    /// Current stored network-byte charge on the peer's outbound window.
    pub used: u64,
    /// Current stored outbound-window ceiling in bytes; it may be the
    /// initial or reset default rather than a received FLOW update.
    pub window: u64,
}
/// Fixed metadata copied from one exact original transfer. It contains no
/// message body, clock sample, mutable owner or reusable capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferDiagnostic {
    /// Original physical next-hop peer, not an inferred ultimate BOX sender.
    pub peer: PeerId,
    /// Original Engine-local communicator client serial, diagnostic only.
    pub client_serial: u64,
    /// Original communicator-local queue number.
    pub queue: u32,
    /// Original Engine-local queue-generation serial, diagnostic only.
    pub route: u64,
    /// The exact original physical client remains in the Engine's client table.
    pub client_live: bool,
    /// The exact original queue generation remains, with its current counters.
    pub queue_state: Option<QueueDiagnostic>,
    /// Current original transfer admission/exposure/local-result facts.
    pub state: TransferState,
    /// Original output bypasses peer FLOW charging, independently of queue grants.
    pub bypass: bool,
    /// Original message bytes covered by actual successful local1210 callbacks.
    pub covered_bytes: usize,
    /// Complete original message extent that those callbacks must cover.
    pub total_bytes: usize,
    /// Original parent chunk rows still awaiting local packet/source disposition.
    pub live_chunks: usize,
    /// Original common Job serial, including after that Job already ended.
    pub job_serial: u64,
    /// Original Job if still retained; staging progress is distinct from coverage.
    pub job: Option<JobDiagnostic>,
    /// Current counters of the original physical next-hop peer, if retained.
    pub flow: Option<FlowDiagnostic>,
    /// Already committed Engine monotonic coordinate; no clock is sampled here.
    pub last_monotonic: MonoInstant,
    /// Global local attempts currently retained by this Engine.
    pub attempts: usize,
    /// Global domain output frames awaiting their host, excluding native FIFOs.
    pub outputs: usize,
    /// Original ordinary message/attempt limit.
    pub message_limit: usize,
    /// Original additional control message/attempt slots.
    pub control_message_reserve: usize,
}
enum VirtualState {
    Staged {
        bytes: FrameBuffer,
        origin: Option<ClientId>,
        next: Option<NonZeroUsize>,
    },
    Admitted {
        claim: u64,
    },
}
struct VirtualRow {
    serial: u64,
    path: PathKey,
    job: u64,
    mid: [u8; 8],
    state: VirtualState,
    expires: u64,
    control: bool,
    remote: Option<RecordId>,
    canceled: bool,
}
impl VirtualRow {
    fn staged(&self) -> bool {
        matches!(self.state, VirtualState::Staged { .. })
    }

    fn packet<'a>(&'a self, engine: &'a Engine, slot: usize) -> Option<VirtualPacket<'a>> {
        let VirtualState::Staged { bytes, origin, .. } = &self.state else {
            return None;
        };
        Some(VirtualPacket {
            instance: &engine.instance,
            key: VirtualKey {
                slot,
                serial: self.serial,
            },
            path_key: self.path,
            target: engine.peers[self.path.slot].id(),
            origin: origin.as_ref(),
            bytes,
            without_fc: self.control,
            until: MonoInstant(self.expires),
        })
    }
}
pub(super) struct TxBook {
    virtuals: VirtualQueue,
    transfers: Transfers,
}
impl TxBook {
    pub(super) fn new(limits: Limits, queue_limit: usize) -> Result<Self, Error> {
        Ok(Self {
            virtuals: VirtualQueue::new(queue_limit)?,
            transfers: Transfers::new(limits.messages)?,
        })
    }

    pub(super) fn release_idle_storage(&mut self) {
        self.virtuals.release_idle_storage();
        self.transfers.release_idle_storage();
    }

    pub(super) fn transfer_queue(&self, job: u64) -> Option<&DirectQueue> {
        let index = self.transfers.position_by_job(job)?;
        Some(&self.transfers[index].queue)
    }

    pub(super) fn note_chunk_exposed(&mut self, job: u64) {
        if let Some(index) = self.transfers.position_by_job(job) {
            self.transfers[index].note_exposed();
        }
    }

    pub(super) fn finish_chunk_if(
        &mut self,
        chunk: ChunkBinding,
        state: SendState,
        matches_queue: impl FnOnce(&DirectQueue) -> bool,
    ) -> bool {
        let index = self.transfers.position_by_job(chunk.job);
        debug_assert!(index.is_some(), "live chunk has an original transfer");
        let Some(index) = index else {
            return false;
        };
        let transfer = &mut self.transfers[index];
        if !matches_queue(&transfer.queue) {
            return false;
        }
        transfer.finish_chunk(chunk.span, state);
        true
    }
}
impl Book {
    pub(super) fn retire_tx_source(&mut self) {
        self.tx.virtuals.cancel(|_| true);
    }

    pub(super) fn cancel_replaced_staging(&mut self, generation: NonZeroU64) {
        self.tx
            .virtuals
            .cancel_staged(|v| v.path.generation == generation);
    }

    pub(super) fn cancel_withdrawn_path(&mut self, slot: usize) {
        self.tx.virtuals.cancel(|v| v.path.slot == slot);
    }
    pub(super) fn tx_debts(&self, source: &Source) -> usize {
        if self.source.as_ref() != Some(source) {
            return 0;
        }
        self.tx.virtuals.len() + self.tx.transfers.source_debts(source)
    }
    pub(in crate::engine) fn virtual_room(&self, limit: usize) -> bool {
        self.tx.virtuals.len() < limit
    }
    pub(in crate::engine) fn job_finished(&mut self, job: &Job) {
        if job.traffic.is_transfer()
            && let Some(index) = self.tx.transfers.position_by_job(job.id)
        {
            self.tx.transfers[index].finish_job();
        }
    }
    pub(in crate::engine) fn job_retired(&mut self, job: &Job) {
        if job.traffic.is_transfer()
            && let Some(index) = self.tx.transfers.position_by_job(job.id)
        {
            self.tx.transfers[index].retire_job();
        }
        self.tx.virtuals.cancel(|v| v.job == job.id);
    }
}
impl Engine {
    fn virtual_id(&self, key: VirtualKey) -> VirtualId {
        VirtualId {
            instance: self.instance.clone(),
            key,
        }
    }

    fn virtual_key(&self, id: &VirtualId) -> Option<VirtualKey> {
        Arc::ptr_eq(&self.instance, &id.instance).then_some(id.key)
    }

    /// Oldest live control frame, or the oldest live ordinary stream head.
    pub fn dv_virtual_packet(&self) -> Option<VirtualPacket<'_>> {
        self.dv_virtual_packet_where(|_| true)
    }
    /// Select the oldest eligible control or, if none, the oldest eligible
    /// ordinary stream head. A stream belongs to one local submitter and target
    /// on this source. Refusing its head leaves the live successors blocked;
    /// admission, cancellation or expiry lets the next frame become its head.
    /// The predicate sees at most one frame per stream; its call order is
    /// unspecified. Retained Actor receipts do not participate in selection.
    pub fn dv_virtual_packet_where(
        &self,
        eligible: impl FnMut(&VirtualPacket<'_>) -> bool,
    ) -> Option<VirtualPacket<'_>> {
        if !self.dv_accepting() {
            return None;
        }
        self.dv_bridge.tx.virtuals.select(self, eligible)
    }
    /// Lend the staged packet to a synchronous Actor admission.
    ///
    /// Acceptance releases the Engine's staging allocation and keeps the
    /// original Job and ACK association. Refusal keeps the same frame and
    /// deadline staged; its attempt cannot complete a later admission.
    ///
    /// # Errors
    ///
    /// Returns a source, order or lifetime error before calling the Actor.
    /// A callback that detaches the allocation and then refuses violates the
    /// contract; the Engine reports `Conflict` and retires that local attempt.
    pub fn dv_try_virtual<T, E>(
        &mut self,
        id: &VirtualId,
        accept: impl FnOnce(VirtualAttempt, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        if !self.dv_accepting() {
            return Err(Error::Stale);
        }
        let key = self.virtual_key(id).ok_or(Error::Stale)?;
        let position = self
            .dv_bridge
            .tx
            .virtuals
            .admission_position(key, self.last_monotonic)?;
        let attempt = VirtualAttempt {
            id: id.clone(),
            claim: self.dv_bridge.next()?,
        };
        match self
            .dv_bridge
            .tx
            .virtuals
            .try_admit(position, attempt, accept)?
        {
            VirtualAdmission::Accepted { charge, value } => {
                self.buffered_other -= charge;
                Ok(Ok(value))
            }
            VirtualAdmission::Refused(error) => Ok(Err(error)),
            VirtualAdmission::DetachedOnRefusal { charge } => {
                self.buffered_other -= charge;
                self.remove_virtual(key, VirtualRow::staged)?;
                Err(Error::Conflict)
            }
        }
    }
    /// Actual source/path/task retirement observed by the coordinator.
    pub fn dv_virtual_canceled(&self, id: &VirtualId) -> bool {
        self.virtual_key(id)
            .and_then(|key| self.dv_bridge.tx.virtuals.get(key))
            .is_none_or(|v| v.canceled)
    }
    /// Return exact original Actor output metadata after its real local write or
    /// terminal failure. This only unlocks the existing remote-ACK retry record;
    /// it never marks remote coverage or regenerates the old BOX nonce.
    pub fn dv_finish_virtual(
        &mut self,
        original: VirtualAttempt,
    ) -> Result<(), Rejected<VirtualAttempt>> {
        let Some(key) = self.virtual_key(&original.id) else {
            return Err(Rejected {
                reason: Error::Stale,
                value: original,
            });
        };
        let v = self
            .remove_virtual(key, |row| {
                matches!(row.state, VirtualState::Admitted { claim } if claim == original.claim)
            })
            .map_err(|reason| Rejected {
                reason,
                value: original,
            })?;
        if v.canceled {
            let peer = &mut self.peers[v.path.slot];
            // A retired parent may have burned the ultimate peer's historical
            // FLOW charge before its BOX reached native admission. Preserve
            // that history and let a real FLOW exchange recover the window.
            peer.flow_dirty = true;
            peer.flow_next = peer.flow_next.min(self.last_monotonic);
        }
        Ok(())
    }
    /// Admit an actual Actor immutable output as one original existing direct
    /// Job. Common transmit_job selects fragments/reliability and actual queue
    /// grants. Admission can take the original input allocation; refusal
    /// leaves it with the caller. This alone is not native MQ admission.
    pub fn dv_enqueue_transfer(
        &mut self,
        source: &Source,
        queue: &DirectQueue,
        input: FrameInput<'_>,
        bypass: bool,
        remaining: Duration,
        times: Times,
    ) -> Result<TransferId, Error> {
        self.dv_check_source(source)?;
        self.dv_queue_index(queue, times.monotonic().0)?;
        if self.dv_bridge.tx.transfers.len() == self.limits.messages {
            return Err(Error::Capacity);
        }
        if !matches!(
            Frame::decode(input.bytes())?
                .header()
                .message_type()
                .value(),
            dv::LEARN_TYPE | dv::BOX_TYPE
        ) {
            return Err(Error::Unsupported);
        }
        let written = Coverage::new(input.bytes().len(), 0)?;
        let until = times
            .monotonic()
            .0
            .checked_add(remaining.0)
            .filter(|n| *n != u64::MAX && remaining.0 > 0)
            .ok_or(Error::Deadline)?;
        self.dv_bridge.tx.transfers.reserve(self.limits.messages)?;
        let traffic = if bypass {
            Traffic::DvFlowExempt(queue.route)
        } else {
            Traffic::DvPayload(queue.route)
        };
        let peer = self.peers.position(queue.peer).ok_or(Error::Stale)?;
        let mut job = self.prepare_job(peer, input, None, traffic)?;
        job.expires = until;
        let transfer = Transfer::new(&job, source, queue, written);
        let id = transfer.id.clone();
        self.commit_job(job);
        self.dv_bridge.tx.transfers.push(transfer);
        Ok(id)
    }
    /// Actual immutable chunk1209 admission, reported synchronously before any
    /// physical write. Returns its original whole-packet parent if present.
    pub fn dv_chunk_queued(&mut self, id: &SendId) -> Result<Option<TransferId>, Error> {
        let Some(chunk) = self.dv_send_receipt(id)?.chunk() else {
            return Ok(None);
        };
        let index = self
            .dv_bridge
            .tx
            .transfers
            .position_by_job(chunk.job)
            .ok_or(Error::Stale)?;
        let transfer = &mut self.dv_bridge.tx.transfers[index];
        transfer.note_queued();
        Ok(Some(transfer.id.clone()))
    }
    /// Exact current whole output parent of an original native chunk.
    pub fn dv_chunk_parent(&self, id: &SendId) -> Option<TransferId> {
        let chunk = self.dv_send_receipt(id).ok()?.chunk()?;
        let index = self.dv_bridge.tx.transfers.position_by_job(chunk.job)?;
        Some(self.dv_bridge.tx.transfers[index].id.clone())
    }
    /// Recognize only an already-minted original common-transmit1209 record.
    pub fn dv_frame_tag(&self, owner: &ClientId, frame: &[u8]) -> Option<SendId> {
        if self.dv_bridge.sends.is_empty() {
            return None;
        }
        let frame = SendFrame::decode(frame)?;
        let receipt = self.dv_bridge.sends.get(frame.mid)?;
        if !frame.matches(owner, receipt.queue(&self.dv_bridge.tx)?) {
            return None;
        }
        Some(SendId {
            instance: self.instance.clone(),
            mid: frame.mid,
        })
    }
    /// Actual native/job state; no polling generates a receipt.
    pub fn dv_transfer_state(&self, id: &TransferId) -> Result<TransferState, Error> {
        self.dv_bridge
            .tx
            .transfers
            .find(id)
            .map(Transfer::state)
            .ok_or(Error::Stale)
    }
    /// Actual terminal local disposition only after the original common Job
    /// ended and every original native chunk has a known disposition. A local
    /// Written result alone cannot release an active Job's remote-ACK debt.
    /// This read-only business query neither retires nor advances any owner.
    pub fn dv_transfer_completion(
        &self,
        id: &TransferId,
    ) -> Result<Option<TransferOutcome>, Error> {
        self.dv_bridge
            .tx
            .transfers
            .find(id)
            .map(Transfer::completion)
            .ok_or(Error::Stale)
    }
    /// Copy bounded facts from the same original transfer and retained records.
    /// Missing/foreign/retired IDs return None; no budget, preflight, queue or
    /// clock is advanced, and the copied labels cannot authorize any operation.
    pub fn dv_transfer_diagnostic(&self, id: &TransferId) -> Option<TransferDiagnostic> {
        let transfer = self.dv_bridge.tx.transfers.find(id)?;
        let queue = &transfer.queue;
        let queue_state = self
            .routes
            .by_serial(queue.route)
            .filter(|route| {
                route.owner == queue.owner
                    && route.description.peer == queue.peer
                    && route.description.id == queue.queue
            })
            .map(|route| QueueDiagnostic {
                available: route.available,
                unlimited: route.unlimited,
                inflight: route.inflight,
                mtu: route.description.mtu,
                valid_until: route.valid_until(),
            });
        Some(TransferDiagnostic {
            peer: queue.peer,
            client_serial: queue.owner.serial,
            queue: queue.queue,
            route: queue.route,
            client_live: self.clients.iter().any(|client| client.id == queue.owner),
            queue_state,
            state: transfer.state(),
            bypass: transfer.flow_exempt,
            covered_bytes: transfer.written.covered_bytes(),
            total_bytes: transfer.written.total_bytes(),
            live_chunks: transfer.live_chunks(),
            job_serial: id.job,
            job: self
                .jobs
                .iter()
                .find(|job| job.id == id.job)
                .map(|job| JobDiagnostic {
                    serial: job.id,
                    bytes: job.message.len(),
                    fresh_offset: job.fresh_offset(),
                    whole_sent: job.whole_sent,
                    expires: job.expires,
                    deferred: job.deferred,
                }),
            flow: self.peers.find(queue.peer).map(|peer| FlowDiagnostic {
                used: peer.outbound_used,
                window: peer.outbound_window,
            }),
            last_monotonic: MonoInstant(self.last_monotonic),
            attempts: self.callbacks.len(),
            outputs: self.output.len(),
            message_limit: self.limits.messages,
            control_message_reserve: self.limits.control_messages,
        })
    }
    /// Original physical owner remains available for actual partial retirement.
    pub fn dv_transfer_owner(&self, id: &TransferId) -> Result<&ClientId, Error> {
        self.dv_bridge
            .tx
            .transfers
            .find(id)
            .map(|r| r.queue.owner())
            .ok_or(Error::Stale)
    }
    /// Cancel only the original unsent suffix/Job. Unknown native chunks still
    /// require actual same-MQ drain/close. Already settled incomplete work does
    /// not acquire a source-loss fact; normal completed Jobs are not retired.
    pub fn dv_cancel_transfer(&mut self, id: &TransferId) -> Result<(), Error> {
        self.dv_bridge.tx.transfers.find(id).ok_or(Error::Stale)?;
        if let Some(i) = self.jobs.position(id.job) {
            let j = self.jobs.remove(i).ok_or(Error::Stale)?;
            self.buffered_other -= j.charge();
            self.remote_acks.remove_job(j.id);
            self.dv_bridge.job_retired(&j);
        }
        Ok(())
    }
    /// Retire metadata only after actual packet/source fact AND original common
    /// Job ended. No live unexpired nonce, packet or ACK debt is silently evicted.
    pub fn dv_take_transfer(
        &mut self,
        id: TransferId,
    ) -> Result<TransferState, Rejected<TransferId>> {
        let Some(i) = self.dv_bridge.tx.transfers.position(&id) else {
            return Err(Rejected {
                reason: Error::Stale,
                value: id,
            });
        };
        if self.dv_bridge.tx.transfers[i].completion().is_none() {
            return Err(Rejected {
                reason: Error::NotReady,
                value: id,
            });
        }
        self.dv_bridge
            .tx
            .transfers
            .remove(i)
            .map(|row| row.state())
            .ok_or(Rejected {
                reason: Error::Stale,
                value: id,
            })
    }
}
pub(in crate::engine) struct VirtualPlan {
    pub(in crate::engine) path: PathId,
    pub(in crate::engine) job: u64,
    pub(in crate::engine) origin: Option<ClientId>,
    pub(in crate::engine) mid: [u8; 8],
    pub(in crate::engine) remote: Option<RecordId>,
    pub(in crate::engine) expires: u64,
    pub(in crate::engine) control: bool,
}
pub(in crate::engine) struct VirtualPrepared {
    serial: u64,
    plan: VirtualPlan,
    insertion: VirtualInsertion,
}
pub(in crate::engine) struct Chunk {
    mid: [u8; 8],
    receipt: Receipt,
    transfer: usize,
    upgrade: Option<Coverage>,
}
impl Engine {
    pub(in crate::engine) fn prepare_virtual(
        &mut self,
        plan: VirtualPlan,
        limit: usize,
    ) -> Result<VirtualPrepared, Error> {
        let peer = self.dv_path_peer(&plan.path)?;
        if peer.virtual_mtu(self.last_monotonic).is_none() {
            return Err(Error::Stale);
        }
        let insertion = self.dv_bridge.tx.virtuals.reserve(&plan, limit)?;
        Ok(VirtualPrepared {
            serial: self.dv_bridge.next()?,
            plan,
            insertion,
        })
    }
}
impl Book {
    pub(in crate::engine) fn commit_virtual(
        &mut self,
        p: VirtualPrepared,
        packet: FrameBuffer,
    ) -> VirtualKey {
        self.tx.virtuals.push(p, packet)
    }
    pub(in crate::engine) fn commit_chunk(&mut self, chunk: Chunk) {
        self.tx.transfers[chunk.transfer].stage_chunk(chunk.upgrade);
        self.sends.push(chunk.mid, chunk.receipt);
    }
}
impl Engine {
    pub(in crate::engine) fn dv_prepare_chunk(
        &mut self,
        job: u64,
        q: usize,
        mid: [u8; 8],
        span: Span,
    ) -> Result<Chunk, Error> {
        let transfer = self
            .dv_bridge
            .tx
            .transfers
            .position_by_job(job)
            .ok_or(Error::Stale)?;
        if self.dv_bridge.sends.len() == self.limits.messages {
            return Err(Error::WouldBlock);
        }
        let original = &self.dv_bridge.tx.transfers[transfer];
        let route = &self.routes[q];
        if original.queue.route != route.serial {
            return Err(Error::Stale);
        }
        let upgrade = original.prepare_chunk(span)?;
        self.dv_bridge.sends.reserve(self.limits.messages)?;
        Ok(Chunk {
            mid,
            receipt: Receipt::fragment(job, span, !route.unlimited),
            transfer,
            upgrade,
        })
    }
}
impl Engine {
    /// Drop only an original never-admitted attempt after source/path retirement.
    /// This releases local staging, not remote coverage or a fabricated ACK.
    pub fn dv_discard_unadmitted(&mut self, id: &VirtualId) -> Result<(), Error> {
        let key = self.virtual_key(id).ok_or(Error::Stale)?;
        self.remove_virtual(key, VirtualRow::staged).map(|_| ())
    }
    fn remove_virtual(
        &mut self,
        key: VirtualKey,
        accept: impl FnOnce(&VirtualRow) -> bool,
    ) -> Result<VirtualRow, Error> {
        let v = self.dv_bridge.tx.virtuals.remove(key, accept)?;
        if let VirtualState::Staged { bytes, .. } = &v.state {
            self.buffered_other -= bytes.retained_bytes();
        }
        if let Some(record) = v.remote {
            self.remote_acks.local_done(record, v.mid);
        }
        Ok(v)
    }
    /// Local expired/source-retired staging work, no native authority.
    pub fn dv_unadmitted_retired(&self, times: Times) -> Option<VirtualId> {
        self.dv_bridge
            .tx
            .virtuals
            .retired(times.monotonic().0)
            .map(|key| self.virtual_id(key))
    }
}
impl Engine {
    /// Clock-free old-source staging cleanup. Admitted Actor origins remain
    /// untouched and must return through their real original completion path.
    pub fn dv_discard_virtual_source(&mut self, source: &Source) -> Result<bool, Error> {
        if self.dv_bridge.source.as_ref() != Some(source) || !self.dv_bridge.retiring {
            return Err(Error::NotReady);
        }
        let Some(key) = self.dv_bridge.tx.virtuals.last_staged() else {
            return Ok(false);
        };
        let _row = self.remove_virtual(key, VirtualRow::staged)?;
        Ok(true)
    }
}
