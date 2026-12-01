//! Explicit trusted Rust-owned committed snapshot boundary. It is never called
//! by IPC/CADET ingress. A checksum is storage integrity, not a peer signature.
use crate::{engine::Core, state::*, *};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;
mod codec;
mod detach;
mod epochs;
mod history;
#[cfg(feature = "alloc")]
mod index;
mod input;
mod originals;
mod page;
mod read;
mod resume;
mod rows;
mod sessions;
#[cfg(feature = "std")]
mod stream;
mod validate;
mod write;
use codec::*;
use detach::Selection;
pub use detach::{GraphDetachment, SessionArchiveKey};
pub(crate) use epochs::ArchivedEpochs;
pub(crate) use history::ArchivedLocalOriginal;
pub(crate) use history::DetachedEpoch;
pub use history::{ArchiveHistoryCell, CommittedGraphSequence, CommittedRoomHistory};
#[cfg(feature = "alloc")]
pub use index::{GraphIndex, GraphOriginal, GraphPageUsage, GraphRecovery};
use input::{ArchiveBytes, Decoder, Input, InputDecoder};
pub use originals::{ArchiveOriginalCell, ArchiveOriginalRange, ArchiveOriginals};
#[cfg(feature = "alloc")]
pub use page::CachedGraphPage;
pub(crate) use page::DetachedKind;
pub use page::{
    CommittedGraphPage, CommittedGraphPageBytes, DetachedDeletion, GraphPageIdentity,
    GraphPageMessage, PreparedGraphPageRef, maximum_graph_page_rows,
};
use rows::*;
pub(crate) use sessions::ArchivedSessions;
#[cfg(feature = "std")]
pub use stream::StreamedArchive;
use validate::DagWorkspace;
pub use validate::{ArchiveGraphCell, CommittedGraphPages};
pub use write::maximum_service_bytes;
const MAGIC: &[u8; 8] = b"GMSHIS09";

fn read_header<'archive>(
    r: &mut Decoder<'archive>,
    limits: Limits,
) -> Result<(Option<ShortHash>, &'archive [ShortHash]), Error> {
    let (historical_peer, count) = read_prefix(r, limits)?;
    let encoded = r.raw(SignerTable::required_bytes(count)?)?;
    Ok((historical_peer, encoded.as_chunks::<32>().0))
}

fn read_prefix(
    r: &mut InputDecoder<impl Input>,
    limits: Limits,
) -> Result<(Option<ShortHash>, usize), Error> {
    if r.array::<{ MAGIC.len() }>()? != *MAGIC {
        return Err(Fault::Authentication.into());
    }
    let _original_local = r.profile()?;
    let historical_peer = r.opt_array()?;
    Ok((historical_peer, r.size(limits.own_signers)?))
}

enum RecoveryOriginals {
    Resident,
    Paged,
}
/// An owned complete serialized service checkpoint. This grants neither durable
/// acceptance nor a live source until the actual storage worker commits it.
#[cfg(feature = "alloc")]
pub struct PreparedArchive {
    body: Zeroizing<Vec<u8>>,
    peer: Option<[u8; 32]>,
}
#[cfg(feature = "alloc")]
impl core::fmt::Debug for PreparedArchive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedArchive([REDACTED], not committed)")
            .field("bytes", &self.body.len())
            .finish()
    }
}
#[cfg(feature = "alloc")]
impl PreparedArchive {
    /// Transfer the exact original sensitive image to the actual storage worker.
    pub fn into_body(self) -> Zeroizing<Vec<u8>> {
        self.body
    }
    /// Last observed local peer encoded as historical metadata, not a new
    /// process's current authority or proof of a shared private master.
    pub const fn historical_peer(&self) -> Option<[u8; 32]> {
        self.peer
    }
    /// Original serialized byte count, not a durable receipt.
    pub fn len(&self) -> usize {
        self.body.len()
    }
    /// Whether the encoded body is empty (valid checkpoints have a fixed prefix).
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }
}

/// A complete prepared checkpoint in caller-owned storage. Only the encoded
/// prefix is borrowed for publication and that prefix is erased on drop. The
/// guard grants neither a durable receipt nor a live source.
pub struct PreparedArchiveRef<'output> {
    body: SliceSink<'output>,
    peer: Option<[u8; 32]>,
}

impl core::fmt::Debug for PreparedArchiveRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedArchiveRef([REDACTED], not committed)")
            .field("bytes", &self.body.expose().len())
            .finish()
    }
}

impl PreparedArchiveRef<'_> {
    /// Borrow the exact complete sensitive image while the original storage
    /// port uses it. The bytes do not outlive this guard.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.body.expose()
    }

    /// Last observed local peer encoded as historical metadata, not a current
    /// process identity or proof of a shared private master.
    #[must_use]
    pub const fn historical_peer(&self) -> Option<[u8; 32]> {
        self.peer
    }

    /// Transfer the encoded prefix to its existing storage scratch owner and
    /// return its length. That owner must erase the original bytes on every
    /// outcome and on drop. Use [`Self::expose`] when the prepared guard should
    /// retain responsibility for erasing the output.
    #[must_use]
    pub fn into_len_for_storage(self) -> usize {
        self.body.into_len_for_storage()
    }
}

struct DecodedHistory<'id, const ROOMS: usize> {
    core: Core<'id, ROOMS>,
    generation: NonZeroU64,
    historical_peer: Option<[u8; 32]>,
}

impl<'id, const ROOMS: usize> DecodedHistory<'id, ROOMS> {
    fn validate(
        mut self,
        graph: DagWorkspace<'_>,
        paged_image: Option<&[u8]>,
        pages: CommittedGraphPages<'_, '_>,
    ) -> Result<Recovered<'id, ROOMS>, Error> {
        self.core
            .validate_archive_using(self.historical_peer, graph, paged_image, pages)?;
        for (_, room) in self.core.rooms.iter_mut() {
            room.has_detached_facts = pages.has_room(&room.key);
        }
        if self.historical_peer.is_none()
            && (self.core.rooms.len() != 0 || self.core.contacts.len() != 0)
        {
            return Err(Fault::Malformed.into());
        }
        // A later PILS observation grants current authority. The recorded
        // lineage is historical and cannot authorize new signatures.
        self.core.local_peer = None;
        Ok(Recovered(self))
    }
}

/// Source-free restoration outcome. All old physical scopes/operations/keys are
/// absent. Historical session eligibility is retained separately from current
/// phase, and peers are unannounced. A new actual transport plus verified in-scope
/// signature is needed to activate eligible historical Active lineage.
pub struct Recovered<'id, const ROOMS: usize = 0>(DecodedHistory<'id, ROOMS>);

impl<'id, const ROOMS: usize> Recovered<'id, ROOMS> {
    /// Consume the exact validated historical owner without creating a live source.
    pub fn into_parts(self) -> (Core<'id, ROOMS>, u64, Option<[u8; 32]>) {
        (self.0.core, self.0.generation.get(), self.0.historical_peer)
    }
}
impl<const ROOMS: usize> core::fmt::Debug for Recovered<'_, ROOMS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveredHistory(no live source)")
            .field("generation", &self.0.generation)
            .finish_non_exhaustive()
    }
}

/// Provisional decoded history awaiting confirmation by the original storage owner.
#[cfg(feature = "alloc")]
pub struct StagedRecovery<'id>(DecodedHistory<'id, 0>);

#[cfg(feature = "alloc")]
impl core::fmt::Debug for StagedRecovery<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StagedRecovery")
            .field("generation", &self.0.generation)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "alloc")]
impl<'id> StagedRecovery<'id> {
    /// Validate the graph and retained signatures after the storage owner
    /// verifies the same original checkpoint and reports its generation.
    ///
    /// # Errors
    /// Drops the staged history on a generation mismatch or failed validation.
    pub fn accept(self, verified_generation: NonZeroU64) -> Result<Recovered<'id>, Error> {
        self.accept_with_pages(verified_generation, CommittedGraphPages::EMPTY)
    }

    /// Validate the working checkpoint and detached pages selected by the same
    /// verified storage root. The working originals remain resident, and the
    /// detached originals remain with their storage owner.
    ///
    /// # Errors
    /// Drops the staged history on a generation mismatch, a failed page or
    /// graph check, or insufficient validation workspace.
    pub fn accept_with_pages(
        self,
        verified_generation: NonZeroU64,
        pages: CommittedGraphPages<'_, '_>,
    ) -> Result<Recovered<'id>, Error> {
        if self.0.generation != verified_generation {
            return Err(Fault::StaleGeneration.into());
        }
        self.0.validate(DagWorkspace::owned(), None, pages)
    }

    /// Begin validating selected pages one at a time under the original root.
    /// The staged working graph owns the attribution checks and is published
    /// only after all pages have passed the joint graph checks.
    ///
    /// # Errors
    /// Rejects a storage receipt for a different checkpoint generation.
    pub fn index_pages(
        self,
        verified_generation: NonZeroU64,
        namespace: [u8; 16],
    ) -> Result<GraphRecovery<'id>, Error> {
        if self.0.generation != verified_generation {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(GraphRecovery::new(self.0, namespace))
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Explicit local codec choice. Original retained message layouts remain separate.
    pub const fn local_profile(&self) -> wire::profile::Profile {
        self.profile
    }

    /// Serialize authenticated SERVICE history and metadata; this is preparation,
    /// not commit/publication. No secret key, current IO job, live source or private
    /// crypto capability is serialized. Size the immutable archive before
    /// allocating its body, so encoding never grows or moves that allocation.
    ///
    /// # Errors
    /// Refuses unavailable originals, unfinished history, non-SERVICE state,
    /// or an archive that does not fit the supplied heap budget.
    #[cfg(feature = "alloc")]
    pub fn prepare_archive(&self, maximum: usize) -> Result<PreparedArchive, Error> {
        let mut sizing = Encoder::new(SizingSink::new(maximum));
        self.encode_archive(&mut sizing)?;
        let mut writer = Encoder::new(OwnedSink::new(sizing.finish())?);
        self.encode_archive(&mut writer)?;
        Ok(PreparedArchive {
            body: writer.finish().into_body()?,
            peer: self.local_peer,
        })
    }

    /// Serialize the same SERVICE checkpoint into bounded caller storage with
    /// no encoder allocation. The storage owner must separately publish the
    /// prepared bytes and observe the outcome. This leaves Core unchanged.
    ///
    /// # Errors
    /// Requires service mode and authenticated, indexed history without client
    /// secrets. If the output is too short or encoding fails, erase all bytes
    /// written during this attempt. Unwritten bytes are left untouched.
    pub fn prepare_archive_into<'output>(
        &self,
        output: &'output mut [u8],
    ) -> Result<PreparedArchiveRef<'output>, Error> {
        let mut writer = Encoder::new(SliceSink::new(output));
        self.encode_archive(&mut writer)?;
        Ok(PreparedArchiveRef {
            body: writer.finish(),
            peer: self.local_peer,
        })
    }

    /// Prepare the original archive format and its next index. Load any cold
    /// frames directly into the output through the current committed image's
    /// range reader. The complete frame is checked against its stored digest.
    ///
    /// # Errors
    /// Refuses an invalid checkpoint, too little storage or an unavailable or
    /// altered original. An error clears the attempted index and output prefix.
    pub fn prepare_paged_archive_into<'output>(
        &self,
        output: &'output mut [u8],
        index: &mut ArchiveOriginals<'_>,
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedArchiveRef<'output>, Error> {
        self.prepare_projected_archive_into(output, index, read, None)
    }

    fn prepare_projected_archive_into<'output>(
        &self,
        output: &'output mut [u8],
        index: &mut ArchiveOriginals<'_>,
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
        selection: Option<Selection<'_>>,
    ) -> Result<PreparedArchiveRef<'output>, Error> {
        index.clear();
        let mut writer = Encoder::new(originals::IndexedSink::new(output, index, read));
        if let Err(error) = self.encode_archive_projected(&mut writer, selection) {
            drop(writer);
            index.clear();
            return Err(error);
        }
        Ok(PreparedArchiveRef {
            body: writer.finish().finish(),
            peer: self.local_peer,
        })
    }

    fn encode_archive(&self, w: &mut Encoder<impl CheckpointSink>) -> Result<(), Error> {
        self.encode_archive_projected(w, None)
    }

    fn encode_archive_projected(
        &self,
        w: &mut Encoder<impl CheckpointSink>,
        selection: Option<Selection<'_>>,
    ) -> Result<(), Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let own_signers = self.own_signers.peers();
        if self.local_peer.is_none()
            && (!own_signers.is_empty() || self.rooms.len() != 0 || self.contacts.len() != 0)
        {
            return Err(Fault::NotReady.into());
        }
        w.raw(MAGIC)?;
        w.profile(self.profile)?;
        w.opt_array(self.local_peer.as_ref())?;
        w.size(own_signers.len())?;
        for peer in own_signers {
            w.raw(peer)?;
        }
        self.write_archive(w, selection)
    }
}

#[cfg(feature = "alloc")]
impl<'id> Core<'id> {
    /// Recover from an already verified local checkpoint with borrowed bytes.
    /// Retained originals are cryptographically rechecked. Deleted payloads
    /// remain durable acceptance facts with structural checks.
    pub fn recover_archive(
        instance: &'id mut Instance,
        store: &impl CommittedArchive,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
    ) -> Result<Recovered<'id>, Error> {
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            DagWorkspace::owned(),
            RecoveryOriginals::Resident,
            CommittedGraphPages::EMPTY,
            || Self::new(instance, Mode::Service, limits, local_profile),
        )
    }

    /// Stage recovery directly into resident frame and metadata storage.
    ///
    /// The reader must select one original local checkpoint. The staged core
    /// can only be accepted after the storage owner confirms that checkpoint.
    /// [`StagedRecovery::accept`] then applies the same graph and signature
    /// validation as [`Self::recover_archive`].
    ///
    /// # Errors
    /// Refuses oversized, malformed or over-budget history and propagates
    /// original reader errors.
    pub fn stage_archive_recovery(
        instance: &'id mut Instance,
        source: &mut impl ArchiveRead,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
    ) -> Result<StagedRecovery<'id>, Error> {
        let generation = source.generation();
        let length = source.remaining();
        if length > maximum {
            return Err(Fault::InvalidInput.into());
        }
        Self::decode_archive(
            InputDecoder::sequential(source, length),
            generation,
            limits,
            None,
            || Self::new(instance, Mode::Service, limits, local_profile),
        )
        .map(StagedRecovery)
    }

    /// Recover through the same committed owned-store boundary, retaining
    /// original signed frames in the supplied caller-owned pool. Checkpoint
    /// format, validation and source-free authority are identical to
    /// [`Self::recover_archive`]. Room metadata still uses the core's tables.
    ///
    /// # Errors
    /// Uses the same validation errors as [`Self::recover_archive`]. Recovery
    /// can also fail if the supplied frame pool cannot hold the retained
    /// originals. On failure the attempted pool owner is dropped and erased.
    pub fn recover_archive_with_frame_pool(
        instance: &'id mut Instance,
        store: &impl CommittedArchive,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
        pool: OriginalPool<'id, 'id>,
        workspace: &'id mut [u8],
    ) -> Result<Recovered<'id>, Error> {
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            DagWorkspace::owned(),
            RecoveryOriginals::Resident,
            CommittedGraphPages::EMPTY,
            || Self::with_frame_pool(instance, limits, local_profile, pool, workspace),
        )
    }

    /// Recover a committed service archive into caller-owned room history and
    /// signed-frame storage. The retained room indices select the same fixed
    /// partitions used by [`Self::with_fixed_history`]. The checkpoint format,
    /// validation and source-free authority match [`Self::recover_archive`].
    ///
    /// # Errors
    /// Uses the same validation errors as [`Self::recover_archive`]. Recovery
    /// also fails if the supplied history partitions or frame pool cannot hold
    /// the retained state. Failure drops the staged owner and erases its frames.
    #[expect(
        clippy::too_many_arguments,
        reason = "The fixed history constructor inputs are followed by the archive provider and its byte bound"
    )]
    pub fn recover_archive_with_fixed_history(
        instance: &'id mut Instance,
        limits: Limits,
        local_profile: wire::profile::Profile,
        pool: OriginalPool<'id, 'id>,
        workspace: &'id mut [u8],
        storage: RoomHistoryStorage<'id>,
        store: &impl CommittedArchive,
        maximum: usize,
    ) -> Result<Recovered<'id>, Error> {
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            DagWorkspace::owned(),
            RecoveryOriginals::Resident,
            CommittedGraphPages::EMPTY,
            || Self::with_fixed_history(instance, limits, local_profile, pool, workspace, storage),
        )
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Recover a committed archive using the caller-owned storage supplied to
    /// [`Self::with_service_buffers`]. Recovered history uses the original
    /// format and restores no live sources, work or signing authority.
    ///
    /// # Errors
    /// Rejects malformed or unauthenticated history. The supplied buffers
    /// must meet the service constructor's capacity requirements and hold
    /// the retained state. The graph workspace needs one cell per slot in
    /// the larger of the message and epoch tables. A rejected recovery drops
    /// the staged state.
    pub fn recover_archive_with_service_buffers(
        instance: &'id mut Instance,
        store: &impl CommittedArchive,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
        buffers: ServiceBuffers<'id, ROOMS>,
        graph: &mut [ArchiveGraphCell],
    ) -> Result<Recovered<'id, ROOMS>, Error> {
        let graph = DagWorkspace::with_cells(graph, limits)?;
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            graph,
            RecoveryOriginals::Resident,
            CommittedGraphPages::EMPTY,
            || Self::with_service_buffers(instance, limits, local_profile, buffers),
        )
    }

    /// Recover fixed service history with settled content left in the verified
    /// checkpoint. Verify the exact signed frame in place before exposing the
    /// recovered core; only frames required in memory use the resident pool.
    /// The owner must keep the original committed image readable by range.
    ///
    /// # Errors
    /// Uses the same authority, signature, graph and capacity checks as
    /// [`Self::recover_archive_with_service_buffers`].
    pub fn recover_paged_archive_with_service_buffers(
        instance: &'id mut Instance,
        store: &impl CommittedArchive,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
        buffers: ServiceBuffers<'id, ROOMS>,
        graph: &mut [ArchiveGraphCell],
    ) -> Result<Recovered<'id, ROOMS>, Error> {
        let graph = DagWorkspace::with_cells(graph, limits)?;
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            graph,
            RecoveryOriginals::Paged,
            CommittedGraphPages::EMPTY,
            || Self::with_service_buffers(instance, limits, local_profile, buffers),
        )
    }

    /// Recover the exact working checkpoint and detached graph pages selected
    /// by one pinned native root. The complete durable graph and retained
    /// signatures are verified before returning. Detached originals remain on
    /// their pages and do not consume working slots or original frame storage.
    ///
    /// # Errors
    /// Refuses malformed, mixed or unauthenticated history and insufficient
    /// workspace. Size the graph cells for the maximum detached rows in one
    /// room using [`ArchiveGraphCell::required_cells_with_detached`].
    #[expect(
        clippy::too_many_arguments,
        reason = "fixed storage input retains separate buffers, graph scratch and pinned pages"
    )]
    pub fn recover_rooted_archive_with_service_buffers(
        instance: &'id mut Instance,
        store: &impl CommittedArchive,
        limits: Limits,
        local_profile: wire::profile::Profile,
        maximum: usize,
        buffers: ServiceBuffers<'id, ROOMS>,
        graph: &mut [ArchiveGraphCell],
        pages: CommittedGraphPages<'_, '_>,
    ) -> Result<Recovered<'id, ROOMS>, Error> {
        Self::recover_archive_using(
            store,
            limits,
            maximum,
            DagWorkspace::with_cells(graph, limits)?,
            RecoveryOriginals::Paged,
            pages,
            || Self::with_service_buffers(instance, limits, local_profile, buffers),
        )
    }

    fn recover_archive_using(
        store: &impl CommittedArchive,
        limits: Limits,
        maximum: usize,
        graph: DagWorkspace<'_>,
        originals: RecoveryOriginals,
        pages: CommittedGraphPages<'_, '_>,
        new_core: impl FnOnce() -> Result<Self, Error>,
    ) -> Result<Recovered<'id, ROOMS>, Error> {
        let generation = NonZeroU64::new(store.generation()).ok_or(Fault::InvalidInput)?;
        let archive = store.expose_committed();
        if archive.len() > maximum {
            return Err(Fault::InvalidInput.into());
        }
        let paged_image = match originals {
            RecoveryOriginals::Resident => None,
            RecoveryOriginals::Paged => Some(archive),
        };
        Self::decode_archive(
            Decoder::new(archive),
            generation,
            limits,
            paged_image,
            new_core,
        )?
        .validate(graph, paged_image, pages)
    }

    fn decode_archive(
        mut r: InputDecoder<impl Input>,
        generation: NonZeroU64,
        limits: Limits,
        paged_image: Option<&[u8]>,
        new_core: impl FnOnce() -> Result<Self, Error>,
    ) -> Result<DecodedHistory<'id, ROOMS>, Error> {
        let (historical_peer, signers) = read_prefix(&mut r, limits)?;
        r.check_len(SignerTable::required_bytes(signers)?)?;
        let mut core = new_core()?;
        let budget = core.remaining_bytes();
        core.used += core.own_signers.restore(signers, budget, || r.array())?;
        core.read_archive(&mut r, generation.get(), paged_image)?;
        r.end()?;
        Ok(DecodedHistory {
            core,
            generation,
            historical_peer,
        })
    }
    /// Borrow accepted original rows from a retained room without constructing
    /// sources or replaying signed data through live ingress. Each item reports
    /// any error resolving its retained original frame.
    pub fn retained_messages(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = Result<MessageRef<'_, 'id>, Error>> + '_, Error> {
        let r = self.check_room(room)?;
        let room = self.rooms.get(r)?;
        Ok(room
            .history
            .iter()
            .map(|(_, row)| MessageRef::new(row, room, &self.frames, self.instance)))
    }
    /// Enumerate actual retained room generations to populate a runtime directory.
    /// This read does not announce ports or construct live Peer/app sources.
    pub fn retained_rooms(&self) -> impl Iterator<Item = Room<'id>> + '_ {
        self.rooms.iter().map(|(slot, _)| self.event_room(slot))
    }
}

fn has_client_message_state(node: &Node) -> bool {
    #[cfg(feature = "alloc")]
    {
        node.plaintext.is_some() || node.recipient.is_some()
    }
    #[cfg(not(feature = "alloc"))]
    {
        let _ = node;
        false
    }
}

#[cfg(all(test, feature = "alloc"))]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check trusted archive projection, signed frames and custody invariants"
)]
mod transient_tests;
