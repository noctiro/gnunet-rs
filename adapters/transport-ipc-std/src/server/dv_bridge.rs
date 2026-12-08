//! Physical DV ports. No crypto, actor or persistence owner is hidden in Server.
use super::*;
use gnunet_transport::dv_bridge::{self as dv, DirectQueue, Ingress, IngressId, SendId, Source};
use gnunet_transport::p2p::DvFrame;
use gnunet_wire::official::FrameInput;

mod deadlines;
pub(super) use deadlines::{Deadlines, Debt};

pub(super) enum InboxWake {
    Idle,
    At(Instant),
    Expired(dv::IngressEnd),
}
/// Actual original input budget. No operation restarts its first-byte timeout.
#[derive(Clone, Copy, Debug)]
pub struct InputBudget {
    /// Native immutable original first-byte/source target.
    pub hard: Instant,
    /// Logical target derived once from the same sample and remaining native time.
    pub until: AbsoluteTime,
}
/// Original queue cause and independent rollback cause remain distinct.
#[derive(Debug)]
pub struct QueueError {
    /// Original allocation/source/admission cause.
    pub cause: Error,
    /// Independent failure rolling back a never-admitted exact SEND debit.
    pub cleanup: Option<Error>,
}
impl From<Error> for QueueError {
    fn from(cause: Error) -> Self {
        Self {
            cause,
            cleanup: None,
        }
    }
}
impl core::fmt::Display for QueueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DV queue: {:?}; cleanup={:?}", self.cause, self.cleanup)
    }
}
impl std::error::Error for QueueError {}
pub(super) fn classify_dv(input: &[u8]) -> Option<DvFrame> {
    match gnunet_transport::communicator::Request::decode(input).ok()? {
        gnunet_transport::communicator::Request::Incoming { message, .. } => {
            DvFrame::classify(message)
        }
        _ => None,
    }
}

fn is_dv(input: &[u8]) -> bool {
    classify_dv(input) == Some(DvFrame::Direct)
}
impl Server {
    /// Whether this original source remains attached as a retirement barrier.
    /// External native/FC and worker debts still require their real outcomes.
    pub fn dv_source_active(&self) -> bool {
        self.engine.dv_source_active()
    }

    /// Actual business admission, separate from source-active retirement gate.
    pub fn dv_source_accepting(&self) -> bool {
        self.engine.dv_source_accepting()
    }
    /// Whether the current native input boundary permits one new Actor source.
    /// Partial input and complete DV-dependent frames must run without the
    /// replacement actor first. Reading this state starts no IO.
    pub fn dv_source_attach_ready(&self) -> bool {
        !self
            .clients
            .iter()
            .any(|c| c.input().is_some() || c.io.frame().and_then(classify_dv).is_some())
    }
    /// Bind the ready actor to the Engine and to the native instant represented
    /// by monotonic zero in this Engine's clock. UTC never affects this mapping.
    pub fn dv_attach_source(
        &mut self,
        peer: PeerId,
        native_epoch: Instant,
    ) -> Result<Source, Error> {
        if native_epoch > Instant::now() {
            return Err(Error::InvalidInput);
        }
        if !self.dv_source_attach_ready() {
            return Err(Error::NotReady);
        }
        let source = self.engine.dv_attach_source(peer)?;
        self.dv_native_epoch = Some(native_epoch);
        Ok(source)
    }
    /// Map an original DV deadline onto the attached source's native clock.
    pub fn dv_native_deadline(
        &self,
        source: &Source,
        until: MonoInstant,
    ) -> Result<Instant, Error> {
        if self.engine.dv_current_source() != Some(source) {
            return Err(Error::Stale);
        }
        self.dv_deadline(until)
    }

    fn dv_deadline(&self, until: MonoInstant) -> Result<Instant, Error> {
        self.dv_native_epoch
            .ok_or(Error::Conflict)?
            .checked_add(Duration::from_micros(until.0))
            .ok_or(Error::Overflow)
    }
    /// Actor/source is physically closed. Begin retirement without releasing
    /// Owner's original source-active gate or inventing cleanup completion.
    pub fn dv_begin_retire_source(&mut self, source: &Source) -> Result<(), Error> {
        self.engine.dv_begin_retire_source(source)
    }
    /// Retained original Engine obligations, independent of durable worker join.
    pub fn dv_source_debts(&self, source: &Source) -> usize {
        self.engine.dv_source_debts(source)
    }
    /// Detach the original physically closed source without a clock sample.
    ///
    /// # Errors
    /// A native cleanup failure leaves the source attached. `NotReady` means
    /// source debts remain; `WouldBlock` means path notification output is full.
    pub fn dv_retire_source(&mut self, source: &Source) -> Result<(), Error> {
        if self.engine.dv_current_source() != Some(source) {
            return Err(Error::Stale);
        }
        // Close known direct old-source DV. Unclassified or wrapped input keeps
        // its original tag/deadline and prevents replacement attachment.
        let mut first = None;
        let mut rank = 0;
        while let Some(index) = self.clients.slot_at(rank) {
            let client = &self.clients[index];
            if client.dv_rx_source() == Some(source) && client.io.frame().is_some_and(is_dv) {
                if let Err(error) = self.close_observed(index, RetirementCause::DvSourceRetired) {
                    first.get_or_insert(error);
                }
            } else {
                rank += 1;
            }
        }
        if let Some(error) = first {
            return Err(error);
        }
        self.engine.dv_retire_source(source)?;
        self.dv_native_epoch = None;
        Ok(())
    }
    /// Current eligible direct queue leases, without allocating a snapshot.
    pub fn dv_direct_queues(&self, times: Times) -> impl Iterator<Item = DirectQueue> + '_ {
        self.engine.dv_direct_queues(times)
    }
    /// Next complete direct DV input in rotating slot order. This performs no IO.
    pub fn dv_next_input(&self, cursor: &mut usize) -> Option<ClientId> {
        self.clients.next_dv_input(cursor)
    }
    /// Try synchronous admission of an original communicator frame. A refused
    /// callback leaves its buffer unchanged, and the original cursor and native
    /// deadline remain on the connection. Only acceptance transfers storage.
    ///
    /// # Errors
    ///
    /// Returns routing, source, time and reservation errors. A callback that
    /// detaches the frame and then refuses violates the admission contract.
    pub fn dv_try_input<T, E>(
        &mut self,
        source: &Source,
        owner: &ClientId,
        times: Times,
        accept: impl FnOnce(DirectQueue, Ingress, FrameInput<'_>, InputBudget) -> Result<T, E>,
    ) -> Result<Option<Result<T, E>>, Error> {
        let i = self.clients.slot_of(owner).ok_or(Error::Stale)?;
        if self.clients[i].dv_rx_source() != Some(source) {
            return Err(Error::Stale);
        }
        let now = Instant::now();
        let hard = self.clients[i].input_hard();
        if now >= hard {
            self.close(i)?;
            return Err(Error::Deadline);
        }
        let remaining =
            u64::try_from(hard.duration_since(now).as_micros()).map_err(|_| Error::Overflow)?;
        let until =
            times.absolute_after(gnunet_wire::official::RelativeTime::from_micros(remaining))?;
        let engine = &mut self.engine;
        let result = self.clients.io_mut(i).with_frame_input(|frame| {
            if !is_dv(frame.bytes()) {
                return Ok::<_, Error>(None);
            }
            engine
                .dv_try_native_incoming(source, owner, frame, times, |queue, origin, frame| {
                    accept(queue, origin, frame, InputBudget { hard, until })
                })
                .map(Some)
        });
        let transferred = result.is_some() && self.clients[i].io.frame().is_none();
        if transferred || matches!(&result, Some(Ok(Some(Ok(_))))) {
            self.clients.release_input(i);
        }
        let result = result.transpose()?.flatten();
        if transferred && result.as_ref().is_some_and(Result::is_err) {
            return Err(Error::Conflict);
        }
        Ok(result)
    }
    /// Real actor returned the original debt. Original source loss is distinct
    /// from a successful queued1203. Refusal returns the SAME non-clone value.
    pub fn dv_finish_input(
        &mut self,
        original: Ingress,
    ) -> Result<dv::IngressEnd, gnunet_types::Rejected<Ingress>> {
        self.engine.dv_finish_incoming(original)
    }
    /// Actual private-grant bridge uses this explicit trusted host port. Neither
    /// bytes nor this method alone proves cryptographic or durable authenticity.
    /// The original allocation may be transferred only on successful admission.
    /// Receiving authenticated bytes does not establish a usable return route;
    /// only existing route installation/validation owns that separate authority.
    pub fn dv_deliver(
        &mut self,
        original: &IngressId,
        peer: PeerId,
        input: FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<dv::Delivery, Error> {
        self.engine.dv_deliver(original, peer, input, times, signer)
    }
    /// Prepare/reserve/commit and ACTUALLY enqueue one immutable1209 on its
    /// selected current direct MQ. No await occurs between commit and enqueue.
    /// Returned SendId is local native admission, not full IPC/packet/remote ACK.
    pub fn dv_queue_packet(
        &mut self,
        queue: &DirectQueue,
        bytes: &[u8],
        without_fc: bool,
        hard: Instant,
        times: Times,
    ) -> Result<SendId, QueueError> {
        let i = self.clients.slot_of(queue.owner()).ok_or(Error::Stale)?;
        let now = Instant::now();
        let hard = hard.min(self.clients[i].lease());
        if now >= hard {
            return Err(Error::Deadline.into());
        }
        let remaining = gnunet_types::Duration(
            u64::try_from(hard.duration_since(now).as_micros()).map_err(|_| Error::Overflow)?,
        );
        let prepared = self
            .engine
            .dv_prepare_send(queue, bytes, without_fc, remaining, times)?;
        self.clients.io_mut(i).reserve_tagged(prepared.len())?;
        self.clients.reserve_dv(i)?;
        if Instant::now() >= hard {
            return Err(Error::Deadline.into());
        }
        let (id, owner, bytes) = self
            .engine
            .dv_commit_send(prepared, times)
            .map_err(|r| r.reason)?;
        debug_assert_eq!(owner, self.clients[i].id);
        if let Err(rejected) = self.clients.queue(i, bytes.into(), Some(id.clone())) {
            let cleanup = self.engine.dv_unsent(id).err();
            return Err(QueueError {
                cause: rejected.reason,
                cleanup,
            });
        }
        self.clients.push_dv(i, Debt::Single(id.clone()), hard);
        self.clients.set_output(
            i,
            Some(self.clients[i].output().map_or(hard, |at| at.min(hard))),
        );
        Ok(id)
    }
    /// Exact accumulated IPC/communicator facts. Partial IPC does not report a
    /// complete packet. The owning Bridge consumes only a terminal original row.
    pub fn dv_send_state(&self, id: &SendId) -> Result<dv::SendState, Error> {
        self.engine.dv_send_state(id)
    }
    /// Retire only a real terminal original packet/source fact.
    pub fn dv_take_send(
        &mut self,
        id: SendId,
    ) -> Result<dv::SendState, gnunet_types::Rejected<SendId>> {
        let debt = Debt::Single(id.clone());
        let client = self.dv_deadline_client(&debt);
        let result = self.engine.dv_take_send(id);
        if result.is_ok()
            && let Some(i) = client
        {
            self.clients.remove_dv(i, &debt);
        }
        result
    }
    /// Partial/unknown output cancellation physically closes its ORIGINAL MQ.
    /// This can retire other queues sharing that MQ; it does not invent a safe
    /// per-packet wire CANCEL that the official protocol does not contain.
    pub fn dv_retire_send(&mut self, id: &SendId) -> Result<(), Error> {
        let owner = self.engine.dv_send_owner(id)?.clone();
        if let Some(index) = self.clients.slot_of(&owner) {
            self.close(index)?;
        }
        Ok(())
    }
    fn dv_deadline_client(&self, debt: &Debt) -> Option<ClientSlot> {
        let owner = debt.owner(&self.engine).ok()?;
        self.clients.slot_of(owner)
    }
    /// Admit the immutable actual actor output to the EXISTING common Job path.
    /// On refusal the input remains with its original owner. The observed poll
    /// port supplies queued only after a real first 1209 chunk admission.
    pub fn dv_enqueue_output(
        &mut self,
        source: &Source,
        queue: &DirectQueue,
        frame: FrameInput<'_>,
        bypass: bool,
        hard: Instant,
        times: Times,
    ) -> Result<dv::TransferId, Error> {
        let i = self.clients.slot_of(queue.owner()).ok_or(Error::Stale)?;
        let hard = hard.min(self.clients[i].lease());
        let now = Instant::now();
        if now >= hard {
            return Err(Error::Deadline);
        }
        self.clients.reserve_dv(i)?;
        let left = gnunet_types::Duration(
            u64::try_from(hard.duration_since(now).as_micros()).map_err(|_| Error::Overflow)?,
        );
        let id = self
            .engine
            .dv_enqueue_transfer(source, queue, frame, bypass, left, times)?;
        self.clients.push_dv(i, Debt::Transfer(id.clone()), hard);
        Ok(id)
    }
    /// Actual original common-Job/native result; does not create an ACK.
    pub fn dv_transfer_state(&self, id: &dv::TransferId) -> Result<dv::TransferState, Error> {
        self.engine.dv_transfer_state(id)
    }
    /// Read original Engine transfer facts without native IO, clock sampling,
    /// queue admission or interpreting copied metadata as a callback/permit.
    pub fn dv_transfer_diagnostic(&self, id: &dv::TransferId) -> Option<dv::TransferDiagnostic> {
        self.engine.dv_transfer_diagnostic(id)
    }
    /// Atomically reclaim an original parent whose chunks are all still owned
    /// locally before native admission. No frame is removed from Framed and no
    /// physical or remote write/ACK is inferred from a successful cancellation.
    pub fn dv_cancel_transfer_pre_native(
        &mut self,
        id: &dv::TransferId,
    ) -> Result<dv::TransferCancellation, Error> {
        let owner = self.engine.dv_transfer_owner(id)?;
        let client = self.clients.slot_of(owner);
        if client.is_some_and(|i| {
            self.clients[i].io.tagged_sends().any(|send| {
                self.engine.dv_send_state(send).is_err()
                    || self.engine.dv_chunk_parent(send).as_ref() == Some(id)
            })
        }) {
            return Ok(dv::TransferCancellation::NeedsRetirement);
        }
        let pending_send = self
            .pending_frame
            .as_ref()
            .and_then(|(owner, frame)| self.engine.dv_frame_tag(owner, frame.bytes()));
        // An unclassified DV packet in the original client's staging slot is
        // not proof that this parent has no escaped chunk.
        if self.pending_frame.as_ref().is_some_and(|(client, frame)| {
            client == owner
                && pending_send.is_none()
                && gnunet_wire::official::Frame::decode(frame.bytes()).is_ok_and(|f| {
                    f.header().message_type().value() == 1209
                        && frame.bytes().get(48..).is_some_and(|body| {
                            gnunet_wire::official::Frame::decode(body).is_ok_and(|f| {
                                matches!(f.header().message_type().value(), 1218 | 1219)
                            })
                        })
                })
        }) {
            return Ok(dv::TransferCancellation::NeedsRetirement);
        }
        let pending =
            self.pending_frame
                .as_ref()
                .zip(pending_send.as_ref())
                .map(|((owner, frame), send)| dv::StagedSend {
                    owner,
                    send,
                    bytes: frame.bytes(),
                });
        let result = self.engine.dv_cancel_pre_native_transfer(id, pending)?;
        if let dv::TransferCancellation::Unsent { pending } = result {
            if pending {
                drop(self.pending_frame.take());
            }
            if let Some(i) = client {
                self.clients.remove_dv(i, &Debt::Transfer(id.clone()));
            }
        }
        Ok(result)
    }
    /// Remove only this original deadline after the Engine proved that its
    /// Job and all actual chunks ended, retaining the original local outcome.
    pub(super) fn dv_finish_settled_transfer(
        &mut self,
        id: &dv::TransferId,
    ) -> Result<Option<dv::TransferOutcome>, Error> {
        let outcome = self.engine.dv_transfer_completion(id)?;
        if outcome.is_some() {
            let debt = Debt::Transfer(id.clone());
            if let Some(i) = self.dv_deadline_client(&debt) {
                self.clients.remove_dv(i, &debt);
            }
        }
        Ok(outcome)
    }
    /// Reclaim a fully local original parent atomically. A Job whose actual
    /// chunks and logical ownership all ended has no remaining native debt,
    /// regardless of its terminal local outcome. Only native/unknown chunks
    /// require original MQ closure; no wire CANCEL or peer ACK is invented.
    pub fn dv_retire_transfer(&mut self, id: &dv::TransferId) -> Result<(), Error> {
        if self.dv_finish_settled_transfer(id)?.is_some() {
            return Ok(());
        }
        if matches!(
            self.dv_cancel_transfer_pre_native(id)?,
            dv::TransferCancellation::Unsent { .. }
        ) {
            return Ok(());
        }
        let owner = self.engine.dv_transfer_owner(id)?.clone();
        let state = self.engine.dv_transfer_state(id)?;
        let mut first = self.engine.dv_cancel_transfer(id).err();
        // Actual logical cancellation ends only the original suffix/retry Job.
        // If all native chunks already ended, preserve their local outcome/MQ.
        if self.dv_finish_settled_transfer(id)?.is_some() {
            return first.map_or(Ok(()), Err);
        }
        if let Some(index) = self.clients.slot_of(&owner)
            && let Err(e) = self.close_observed(
                index,
                RetirementCause::DvTransferCancellation {
                    id: id.clone(),
                    state,
                },
            )
        {
            first.get_or_insert(e);
        }
        first.map_or(Ok(()), Err)
    }
    /// Real original ACK/packet/source debt ended; metadata can now be reclaimed.
    pub fn dv_take_transfer(
        &mut self,
        id: dv::TransferId,
    ) -> Result<dv::TransferState, gnunet_types::Rejected<dv::TransferId>> {
        let debt = Debt::Transfer(id.clone());
        let client = self.dv_deadline_client(&debt);
        let result = self.engine.dv_take_transfer(id);
        if result.is_ok()
            && let Some(i) = client
        {
            self.clients.remove_dv(i, &debt);
        }
        result
    }
    pub(super) fn dv_retire_expired(
        &mut self,
        client: ClientSlot,
        cause: RetirementCause,
    ) -> Result<NativeGuardEvent, Error> {
        if let RetirementCause::DvDeadline {
            work: DvRetirementWork::Transfer { id, .. },
            ..
        } = &cause
        {
            if matches!(
                self.dv_cancel_transfer_pre_native(id)?,
                dv::TransferCancellation::Unsent { .. }
            ) {
                return Ok(NativeGuardEvent::TransferUnsent(id.clone()));
            }
            // The fixed native target also ends the original logical Job
            // while canonical time is pending. Only unknown native chunks
            // still require retiring this connection.
            self.engine.dv_cancel_transfer(id)?;
            if let Some(outcome) = self.dv_finish_settled_transfer(id)? {
                return Ok(NativeGuardEvent::TransferSettled {
                    id: id.clone(),
                    outcome,
                });
            }
        }
        let id = self.clients[client].id.clone();
        self.close_observed(client, cause)?;
        Ok(NativeGuardEvent::SourceRetired(id))
    }
}
/// Exact original native admission decision, separate from physical progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAdmission {
    /// The real observer checked this same Actor/source and immutable output.
    /// The caller may now admit this original frame to its physical queue.
    Admit,
    /// Retain this original frame and its fixed targets while other permitted
    /// source/control work progresses. No native admission was authorized.
    Deferred,
    /// The observer requested retirement of this same original parent. Yield
    /// immediately before further native IO so its real transaction can run.
    Retiring,
}
/// Actual synchronous observer of already-minted common-transmit parents.
/// Caller implementation must use its original actor/token mapping, not raw PIDs.
pub trait NativeObserver {
    /// Synchronously project only this same actual Actor/source. A standard
    /// non-DV owner has no DV paths. A source accepting work needs its real
    /// port; a retiring source has already withdrawn its paths.
    fn links(
        &mut self,
        engine: &Engine,
        _peer: PeerId,
    ) -> Result<gnunet_transport::monitor::Links, Error> {
        if engine.dv_source_accepting() {
            Err(Error::NotReady)
        } else {
            Ok(gnunet_transport::monitor::Links::direct())
        }
    }
    /// Preflight the exact original actor/source before native queue admission.
    /// Deferral and original retirement have distinct scheduling consequences;
    /// neither decision authorizes writing or creates a replacement retry.
    fn ready(&mut self, parent: &dv::TransferId, engine: &Engine)
    -> Result<NativeAdmission, Error>;
    /// Actual1209 admission happened; called before any physical write.
    fn queued(&mut self, parent: &dv::TransferId) -> Result<(), Error>;
    /// Actual positive native bytes happened for this original parent.
    fn exposed(&mut self, parent: &dv::TransferId, bytes: usize) -> Result<(), Error>;
    /// Independent actual physical cleanup failure after a triggering error.
    fn cleanup(&mut self, _error: Error) {}
}
pub(crate) struct NoObserver;
impl NativeObserver for NoObserver {
    fn ready(&mut self, _: &dv::TransferId, _: &Engine) -> Result<NativeAdmission, Error> {
        Ok(NativeAdmission::Deferred)
    }
    fn queued(&mut self, _: &dv::TransferId) -> Result<(), Error> {
        Err(Error::NotReady)
    }
    fn exposed(&mut self, _: &dv::TransferId, _: usize) -> Result<(), Error> {
        Err(Error::NotReady)
    }
}
/// Original explicit actual providers; grouping adds no implicit provider/task.
pub struct Ports<'a, S: Signer, E: Entropy, A: AddressStore> {
    /// Actual original identity signing provider.
    pub signer: &'a mut S,
    /// Explicit actual entropy provider.
    pub entropy: &'a mut E,
    /// Actual original address persistence provider.
    pub store: &'a mut A,
}
impl Server {
    /// Read actual next common-transmit staged packet, without copying payload.
    pub fn dv_virtual_packet(&self) -> Option<dv::VirtualPacket<'_>> {
        self.engine.dv_virtual_packet()
    }
    /// Select the oldest eligible control or ordinary stream head without copying its body.
    /// A caller's local refusal cannot authorize a later packet in that stream.
    pub fn dv_virtual_packet_where(
        &self,
        eligible: impl FnMut(&dv::VirtualPacket<'_>) -> bool,
    ) -> Option<dv::VirtualPacket<'_>> {
        self.engine.dv_virtual_packet_where(eligible)
    }
    /// Actual eligible route installation/replacement by the concrete Actor bridge.
    pub fn dv_install_path(
        &mut self,
        source: &Source,
        peer: PeerId,
        mtu: gnunet_transport::dv::BoxMtu,
        remaining: gnunet_types::Duration,
        times: Times,
    ) -> Result<dv::PathId, Error> {
        self.engine
            .dv_install_path(source, peer, mtu, remaining, times)
    }
    /// Actual original route loss; new same-peer paths have distinct IDs.
    pub fn dv_withdraw_path(&mut self, path: &dv::PathId) -> Result<(), Error> {
        self.engine.dv_withdraw_path(path)
    }
    /// Lend an original staged packet to the Actor. Only acceptance transfers
    /// its backing allocation and admits this attempt.
    ///
    /// # Errors
    ///
    /// Returns Engine source, order and deadline errors. Detaching the frame
    /// and then refusing violates the admission contract.
    pub fn dv_try_virtual<T, E>(
        &mut self,
        id: &dv::VirtualId,
        accept: impl FnOnce(dv::VirtualAttempt, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        self.engine.dv_try_virtual(id, accept)
    }
    /// Final actual original Actor attempt outcome releases only local ACK gate.
    pub fn dv_finish_virtual(
        &mut self,
        original: dv::VirtualAttempt,
    ) -> Result<(), gnunet_types::Rejected<dv::VirtualAttempt>> {
        self.engine.dv_finish_virtual(original)
    }
    /// Actual original request/source cancellation, without reassigning a token.
    pub fn dv_virtual_canceled(&self, id: &dv::VirtualId) -> bool {
        self.engine.dv_virtual_canceled(id)
    }
    /// Local never-admitted retired staging. No crypto/store work is replayed.
    pub fn dv_discard_retired(&mut self, times: Times) -> Result<bool, Error> {
        let Some(id) = self.engine.dv_unadmitted_retired(times) else {
            return Ok(false);
        };
        self.engine.dv_discard_unadmitted(&id)?;
        Ok(true)
    }
}
impl Server {
    /// Actually drop this SAME retained complete remote DV frame after permanent
    /// pre-admission refusal. Queue only its original physical FC response; no
    /// application authentication, Actor success or network ACK is invented.
    pub fn dv_discard_original_input(
        &mut self,
        source: &Source,
        owner: &ClientId,
        times: Times,
    ) -> Result<dv::IngressEnd, Error> {
        let i = self.clients.slot_of(owner).ok_or(Error::Stale)?;
        if self.clients[i].dv_rx_source() != Some(source) {
            return Err(Error::Stale);
        }
        let frame = self.clients[i].io.frame().ok_or(Error::NotReady)?;
        let end = self
            .engine
            .dv_drop_native_incoming(source, owner, frame, times)?;
        self.clients.release_input(i);
        Ok(end)
    }
}
impl Server {
    /// Actual complete outer-reassembled DV frame, not a verified sender result.
    pub fn dv_inbox(&self) -> Option<dv::InboxPacket<'_>> {
        self.engine.dv_inbox()
    }
    /// Exact original unadmitted scheduling target; native epoch is supplied by
    /// the same actual Owner Clock, never projected from a fresh UTC sample.
    pub fn dv_inbox_deadline(&self) -> Option<gnunet_types::MonoInstant> {
        self.engine
            .dv_inbox_deadline(self.engine.dv_current_source()?)
    }
    /// Transfer one complete staged envelope on actual Actor admission.
    /// See [`Engine::dv_try_inbox`] for callback and refusal semantics.
    pub fn dv_try_inbox<T, E>(
        &mut self,
        id: &dv::InboxId,
        accept: impl FnOnce(&DirectQueue, Ingress, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Result<T, dv::InboxRefusal<E>>, Error> {
        self.engine.dv_try_inbox(id, accept)
    }
    /// Permanent remote pre-admission refusal or original expiry. Actual local
    /// physical FC disposition is returned; no crypto/application success.
    pub fn dv_discard_inbox(&mut self, id: &dv::InboxId) -> Result<dv::IngressEnd, Error> {
        self.engine.dv_drop_inbox(id)
    }
    /// Clock-free retiring-source cleanup: first close the exact original MQ,
    /// then discard only never-admitted held/inbox bytes and their FC records.
    pub fn dv_discard_unadmitted_source(&mut self, source: &Source) -> Result<bool, Error> {
        let mut progress = false;
        let mut first = None;
        if let Some(owner) = self.engine.dv_unadmitted_owner(source)
            && let Some(index) = self.clients.slot_of(&owner)
        {
            if let Err(e) = self.close(index) {
                first.get_or_insert(e);
            }
            progress = true;
        }
        match self.engine.dv_drop_retired_held(source) {
            Ok(changed) => progress |= changed,
            Err(e) => {
                first.get_or_insert(e);
            }
        }
        match self.engine.dv_discard_inbox_source(source) {
            Ok(changed) => progress |= changed,
            Err(e) => {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(progress), Err)
    }
}
impl Server {
    /// Actual old-source staging cleanup, never a new clock-dependent request.
    pub fn dv_discard_virtual_source(&mut self, source: &Source) -> Result<bool, Error> {
        self.engine.dv_discard_virtual_source(source)
    }
}
impl Server {
    pub(super) fn dv_inbox_wake(&mut self, now: Instant) -> Result<InboxWake, Error> {
        if !self.engine.dv_source_accepting() {
            return Ok(InboxWake::Idle);
        }
        let source = self.engine.dv_current_source().ok_or(Error::Conflict)?;
        let Some(until) = self.engine.dv_inbox_deadline(source) else {
            return Ok(InboxWake::Idle);
        };
        let due = self.dv_deadline(until)?;
        if now < due {
            return Ok(InboxWake::At(due));
        }
        let epoch = self.dv_native_epoch.ok_or(Error::Conflict)?;
        let elapsed = now
            .checked_duration_since(epoch)
            .ok_or(Error::TimeUncertain)?;
        let through = MonoInstant(u64::try_from(elapsed.as_micros()).map_err(|_| Error::Overflow)?);
        let source = source.clone();
        match self.engine.dv_expire_inbox_native(&source, through) {
            Ok(Some(end)) => Ok(InboxWake::Expired(end)),
            // ACK capacity still owns the envelope. Wait for output progress
            // instead of arming a sleep which has already expired.
            Err(Error::Capacity | Error::WouldBlock) => Ok(InboxWake::Idle),
            Ok(None) => Err(Error::Conflict),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod delivery_boundary_tests {
    use super::*;
    use gnunet_eddsa::EddsaPrivateKey;
    use gnunet_transport::{
        dv::LEARN_TYPE,
        p2p::{Challenge, Flow, Reliable, Validation},
    };
    use gnunet_wire::official::{
        Frame,
        communicator::{Characteristics, Queue, Request, Response},
        transport_monitor,
    };

    struct Key(EddsaPrivateKey);
    impl Signer for Key {
        fn identity(&self) -> PeerId {
            PeerId(*self.0.public_key().as_bytes())
        }
        fn sign_validation(&mut self, bytes: &[u8; 48]) -> Result<[u8; 64], Error> {
            Ok(*self.0.sign(35, bytes)?.as_bytes())
        }
    }
    struct FixtureEntropy(u8);
    impl Entropy for FixtureEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
            self.0 = self.0.wrapping_add(1);
            bytes.fill(self.0);
            Ok(())
        }
    }
    fn check(value: bool) -> Result<(), Error> {
        if value { Ok(()) } else { Err(Error::Conflict) }
    }
    fn wire(request: Request<'_>) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; request.encoded_len()?];
        request.encode(&mut bytes)?;
        Ok(bytes)
    }
    struct Store;
    impl AddressStore for Store {
        fn cache_address(&mut self, _: super::super::AddressWrite) {}
    }
    fn times(now: u64) -> Times {
        Times::new(MonoInstant(now), AbsoluteTime::from_micros(1_000_000 + now))
    }
    struct Harness {
        server: Server,
        comm: ClientId,
        carrier: PeerId,
        source: Source,
        local: Key,
    }
    impl Harness {
        fn new() -> Result<Self, Error> {
            Self::with_limits(gnunet_transport::Limits::default())
        }

        fn with_limits(limits: gnunet_transport::Limits) -> Result<Self, Error> {
            let mut local = Key(EddsaPrivateKey::from_seed([11; 32]));
            let mut carrier = Key(EddsaPrivateKey::from_seed([12; 32]));
            let mut entropy = FixtureEntropy(0);
            let mut engine = Engine::new(local.identity(), limits)?;
            let comm = engine.accept()?;
            engine.receive(
                &comm,
                &wire(Request::Register {
                    characteristics: Characteristics::Reliable,
                    can_burst: false,
                    prefix: b"unix",
                })?,
                10,
                &mut local,
                &mut entropy,
            )?;
            engine.receive(
                &comm,
                &wire(Request::QueueSetup(
                    Queue {
                        id: 1,
                        peer: carrier.identity().0,
                        network: 1,
                        mtu: 1024,
                        length: u64::MAX,
                        priority: 0,
                        status: 0,
                    },
                    b"unix-/private/server-delivery-boundary",
                ))?,
                10,
                &mut local,
                &mut entropy,
            )?;
            let mut challenge = None;
            while let Some(output) = engine.output() {
                if let Output::Frame { bytes, .. } = output
                    && Frame::decode(&bytes)?.header().message_type().value() == 1209
                {
                    let inner = bytes.get(48..).ok_or(Error::Truncated)?;
                    if Frame::decode(inner)?.header().message_type().value() == 1303 {
                        challenge = Some(Challenge::decode(inner)?);
                    }
                }
            }
            let challenge = challenge.ok_or(Error::NotFound)?;
            let validity = 1_000_000;
            let signed = Validation {
                signature: carrier
                    .sign_validation(&Validation::signed_region(&challenge.nonce, validity))?,
                nonce: challenge.nonce,
                origin: challenge.origin,
                validity,
            }
            .encode();
            engine.receive(
                &comm,
                &wire(Request::Incoming {
                    flow_control: false,
                    flow_id: [0; 8],
                    validity,
                    peer: carrier.identity().0,
                    neighbour: [0; 32],
                    message: &signed,
                })?,
                10,
                &mut local,
                &mut entropy,
            )?;
            check(engine.snapshot().connected == 1)?;
            let mut server = Server::new(engine, 2, 65535)?;
            let source = server.dv_attach_source(local.identity(), Instant::now())?;
            Ok(Self {
                server,
                comm,
                carrier: carrier.identity(),
                source,
                local,
            })
        }
        fn deliver(&mut self, sender: PeerId, bytes: &[u8]) -> Result<dv::Delivery, Error> {
            // This test invokes the production Server trusted-host port. The
            // header reserves only an Engine ingress, assuming the caller's
            // separate authentication; it is not an AEAD/BOX success fixture.
            let kind = gnunet_transport::dv::BOX_TYPE.to_be_bytes();
            let marker = [0, 4, kind[0], kind[1]];
            let incoming = wire(Request::Incoming {
                flow_control: false,
                flow_id: [0; 8],
                validity: 1_000_000,
                peer: self.carrier.0,
                neighbour: [0; 32],
                message: &marker,
            })?;
            let original = self.server.engine.dv_try_native_incoming(
                &self.source,
                &self.comm,
                incoming.as_slice().into(),
                times(20),
                |_, original, _| Ok::<_, Error>(original),
            )??;
            let id = original.id();
            let result =
                self.server
                    .dv_deliver(&id, sender, bytes.into(), times(20), &mut self.local);
            self.server
                .dv_finish_input(original)
                .map_err(|refused| refused.reason)?;
            result
        }
    }

    #[test]
    fn direct_link_projection_resumes_before_the_retiring_source_detaches() -> Result<(), Error> {
        let mut h = Harness::new()?;
        while h.server.engine.output().is_some() {}
        let client = h.server.engine.accept()?;
        let mut buffer = [0; transport_monitor::REQUEST_BYTES];
        let size = transport_monitor::Request::Links {
            include_unconfirmed: false,
            peer: h.carrier.0,
        }
        .encode(&mut buffer)?;
        let signer = &h.local;
        let receive = |engine: &mut Engine| {
            engine.receive_links_at(
                &client,
                &buffer[..size],
                times(20),
                signer,
                |engine, peer| NoObserver.links(engine, peer),
            )
        };
        assert!(matches!(
            receive(&mut h.server.engine),
            Err(Error::NotReady)
        ));
        h.server.dv_begin_retire_source(&h.source)?;
        assert!(h.server.dv_source_active());
        receive(&mut h.server.engine)?;
        let Some(Output::Frame {
            client: owner,
            bytes,
        }) = h.server.engine.output()
        else {
            return Err(Error::NotFound);
        };
        assert_eq!(owner, client);
        assert!(
            matches!(transport_monitor::Response::decode(&bytes)?, transport_monitor::Response::Link(link)
            if link.target == h.carrier.0 && link.confirmed && link.route == 0)
        );
        let Some(Output::Frame {
            client: owner,
            bytes,
        }) = h.server.engine.output()
        else {
            return Err(Error::NotFound);
        };
        assert_eq!(owner, client);
        assert_eq!(
            transport_monitor::Response::decode(&bytes)?,
            transport_monitor::Response::LinksEnd
        );
        h.server.dv_retire_source(&h.source)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn original_native_guard_expires_dv_ingress_without_a_clock_sample() -> Result<(), Error>
    {
        let limits = gnunet_transport::Limits {
            messages: 8,
            control_messages: 1,
            ..gnunet_transport::Limits::default()
        };
        let mut h = Harness::with_limits(limits)?;
        while h.server.engine.output().is_some() {}
        let until = MonoInstant(1_000_000);
        let flow_id = [23; 8];
        let [hi, lo] = LEARN_TYPE.to_be_bytes();
        let incoming = |flow_id| {
            wire(Request::Incoming {
                flow_control: true,
                flow_id,
                validity: 1_000_000,
                peer: h.carrier.0,
                neighbour: [0; 32],
                message: &[0, 4, hi, lo],
            })
        };
        let packet = incoming(flow_id)?;
        h.server.engine.receive_dv_maintenance_at(
            dv::NativeInput {
                source: &h.source,
                owner: &h.comm,
                frame: packet.as_slice().into(),
                until,
                absolute_until: AbsoluteTime::from_micros(2_000_000),
            },
            times(20),
            &mut h.local,
            &mut FixtureEntropy(0),
        )?;
        let epoch = h.server.dv_native_epoch.ok_or(Error::NotReady)?;
        let due = epoch + Duration::from_micros(until.0);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(h.server.poll_native_guard_at(&mut cx, epoch)?.is_none());
        assert_eq!(
            h.server.alarm.as_ref().map(|alarm| alarm.deadline()),
            Some(due)
        );
        assert!(h.server.dv_inbox().is_some());
        assert!(h.server.engine.output().is_none());

        // Fill the output lane with other original acknowledgements. Expiry
        // must keep the original envelope while its own ACK cannot be queued.
        let output_limit = u64::try_from(limits.messages + limits.control_messages)
            .map_err(|_| Error::Overflow)?;
        for n in 0..output_limit {
            let packet = incoming(n.to_be_bytes())?;
            let original = h.server.engine.dv_try_native_incoming(
                &h.source,
                &h.comm,
                packet.as_slice().into(),
                times(20),
                |_, original, _| Ok::<_, Error>(original),
            )??;
            h.server
                .dv_finish_input(original)
                .map_err(|err| err.reason)?;
        }
        assert!(h.server.poll_native_guard_at(&mut cx, due)?.is_none());
        assert!(h.server.alarm.is_none());
        assert!(h.server.dv_inbox().is_some());
        assert_eq!(h.server.dv_source_debts(&h.source), 1);
        while h.server.engine.output().is_some() {}

        assert!(matches!(
            h.server.poll_native_guard_at(&mut cx, due)?,
            Some(NativeGuardEvent::DvIngressExpired(
                dv::IngressEnd::AckQueued
            ))
        ));
        assert_eq!(h.server.engine.monotonic_now(), MonoInstant(20));
        assert_eq!(h.server.dv_source_debts(&h.source), 0);
        assert!(h.server.dv_inbox().is_none());
        assert!(h.server.take_native_retirement().is_none());
        assert!(matches!(
            h.server.engine.output(),
            Some(Output::Frame { client, bytes })
                if client == h.comm && bytes.bytes().get(8..16) == Some(flow_id.as_slice())
        ));
        assert!(h.server.poll_native_guard_at(&mut cx, due)?.is_none());
        assert!(h.server.engine.output().is_none());
        Ok(())
    }

    #[test]
    fn trusted_server_control_never_creates_a_payload_return_route() -> Result<(), Error> {
        let mut h = Harness::new()?;
        let sender = PeerId(*EddsaPrivateKey::from_seed([13; 32]).public_key().as_bytes());
        let flow = Flow {
            sequence: 1,
            inbound_window: gnunet_transport::p2p::DEFAULT_WINDOW,
            outbound_sent: 0,
            outbound_window: gnunet_transport::p2p::DEFAULT_WINDOW,
            sender_time: 20,
            rtt: 0,
            sync_ready: false,
        }
        .encode();
        check(h.deliver(sender, &flow)? == dv::Delivery::Accepted)?;
        // Only the independently signature-validated physical carrier is up.
        check(h.server.engine().snapshot().connected == 1)?;
        check(matches!(
            h.deliver(sender, &[0, 4, 0, 64]),
            Err(Error::NotReady)
        ))?;
        check(h.server.engine().snapshot().connected == 1)?;
        check(h.server.dv_source_debts(&h.source) == 0)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn partial_registration_finishes_on_original_mq_before_dv_source_handoff()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut signer = Key(EddsaPrivateKey::from_seed([14; 32]));
        let mut entropy = FixtureEntropy(0);
        let mut server = Server::new(
            Engine::new(signer.identity(), gnunet_transport::Limits::default())?,
            1,
            65535,
        )?;
        let (socket, mut communicator) = crate::test_support::pair().await?;
        let client = server.admit(socket)?;
        let slot = server.clients.slot_of(&client).ok_or(Error::Stale)?;
        let lease = server.clients[slot].lease();
        let old = server.dv_attach_source(signer.identity(), Instant::now())?;
        let registration = wire(Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"unix",
        })?;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            communicator.write_all(&registration[..1]).await?;
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            let original = server.clients[slot].input().ok_or(Error::NotReady)?;
            check(!server.dv_source_attach_ready() && server.dv_source_active())?;
            check(server.clients[slot].dv_rx_source() == Some(&old))?;
            server.dv_begin_retire_source(&old)?;
            server.dv_retire_source(&old)?;
            check(!server.dv_source_active() && !server.dv_source_attach_ready())?;
            // Native progress continues on the same accepted MQ and first-byte
            // target after retiring the DV actor.
            communicator.write_all(&registration[1..2]).await?;
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            check(
                server.clients[slot].input() == Some(original)
                    && server.clients[slot].lease() == lease,
            )?;
            check(server.clients[slot].dv_rx_source() == Some(&old))?;
            check(!server.dv_source_attach_ready())?;
            communicator.write_all(&registration[2..]).await?;
            while server.clients[slot].io.frame().is_none() {
                server
                    .step(None, 10, &mut signer, &mut entropy, &mut Store)
                    .await?;
            }
            check(server.dv_source_attach_ready() && server.clients[slot].id == client)?;
            check(server.clients[slot].dv_rx_source().is_none())?;
            // A complete ordinary registration needs no Actor ownership. The
            // exact trusted-host port can now mint its source once, then consume
            // that original complete frame without closing or retagging its MQ.
            let source = server.dv_attach_source(signer.identity(), Instant::now())?;
            check(source != old)?;
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            check(
                server.clients[slot].io.frame().is_none() && server.clients[slot].input().is_none(),
            )?;
            check(server.clients[slot].id == client && server.clients[slot].lease() == lease)?;
            check(server.dv_source_active() && server.take_native_retirement().is_none())?;
            server.dv_begin_retire_source(&source)?;
            server.dv_retire_source(&source)?;
            server.shutdown()?;
            let mut byte = [0; 1];
            check(communicator.read(&mut byte).await? == 0)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn complete_old_reliable_dv_keeps_its_original_input_until_flow_release()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut signer = Key(EddsaPrivateKey::from_seed([14; 32]));
        let mut entropy = FixtureEntropy(0);
        let mut server = Server::new(
            Engine::new(signer.identity(), gnunet_transport::Limits::default())?,
            1,
            65535,
        )?;
        let (socket, mut communicator) = crate::test_support::pair().await?;
        let client = server.admit(socket)?;
        let slot = server.clients.slot_of(&client).ok_or(Error::Stale)?;
        let lease = server.clients[slot].lease();
        let source = server.dv_attach_source(signer.identity(), Instant::now())?;
        let registration = wire(Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"unix",
        })?;
        let [hi, lo] = LEARN_TYPE.to_be_bytes();
        let mut wrapper = [0; 28];
        Reliable {
            countdown: 0,
            uuid: [15; 16],
            message: &[0, 4, hi, lo],
        }
        .encode(&mut wrapper)?;
        let peer = [16; 32];
        let flow_id = [17; 8];
        let original = wire(Request::Incoming {
            flow_control: true,
            flow_id,
            validity: 1_000_000,
            peer,
            neighbour: [0; 32],
            message: &wrapper,
        })?;

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            communicator.write_all(&registration).await?;
            while server.clients[slot].io.frame().is_none() {
                server
                    .step(None, 10, &mut signer, &mut entropy, &mut Store)
                    .await?;
            }
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            communicator.write_all(&original[..1]).await?;
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            let deadline = server.clients[slot].input().ok_or(Error::NotReady)?;
            server.dv_begin_retire_source(&source)?;
            server.dv_retire_source(&source)?;
            communicator.write_all(&original[1..]).await?;
            while server.clients[slot].io.frame().is_none() {
                server
                    .step(None, 10, &mut signer, &mut entropy, &mut Store)
                    .await?;
            }
            let held = &server.clients[slot];
            check(held.io.frame() == Some(original.as_slice()))?;
            check(held.input() == Some(deadline) && held.dv_rx_source() == Some(&source))?;
            check(held.id == client && held.lease() == lease)?;
            check(matches!(
                server.dv_attach_source(signer.identity(), Instant::now()),
                Err(Error::NotReady)
            ))?;

            // The ordinary route check rejects this unvalidated sender and
            // releases the exact communicator callback on its original MQ.
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            server
                .step(None, 10, &mut signer, &mut entropy, &mut Store)
                .await?;
            let mut reply = [0; 48];
            communicator.read_exact(&mut reply).await?;
            check(Response::decode(&reply)? == Response::Received(flow_id, peer))?;
            check(server.clients[slot].id == client && server.clients[slot].lease() == lease)?;
            check(server.take_native_retirement().is_none() && server.dv_inbox().is_none())?;
            let replacement = server.dv_attach_source(signer.identity(), Instant::now())?;
            check(replacement != source && server.dv_source_debts(&replacement) == 0)?;
            server.dv_begin_retire_source(&replacement)?;
            server.dv_retire_source(&replacement)?;
            server.shutdown()?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        Ok(())
    }
}
