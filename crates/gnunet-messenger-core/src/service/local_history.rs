//! Local SERVICE history permissions and delivery metadata.

use super::{
    ServiceAttribution, ServiceRequestAuthority,
    history::{HistoryLeaf, ServiceHistoryItem, visit_history_leaves},
};
use crate::{
    CommittedServiceOriginal, Core, Error, Hash, HistoryWorkspace, MemberSession, MessagePhase,
    Mode, OriginalLayout, PublicKey, RetainedId, Room, ShortHash, Slot, Source,
    archive::{ArchivedLocalOriginal, ArchivedSessions, CommittedRoomHistory},
    graph,
    room_history::{HistoryLocation, LayeredHistory},
    state::{Authentication, Node, RoomRow, SessionReadBounds, SessionRow},
    wire,
};
use core::num::NonZeroU64;
use gnunet_crypto::hash512;
use gnunet_types::Error as Fault;
use wire::{envelope::Kind, padding::Decode};

/// The lookup outcome for an authenticated local GET.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceLocalHistory {
    /// The source has no current member session and is not owed a reply.
    NoSession,
    /// No authenticated leaf resolved the requested hash.
    Missing,
    /// A local leaf resolved it, whether or not it could be disclosed.
    Resolved,
}

/// The location of an original selected under a local GET's current history rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceLocalHistoryMatch<'id> {
    /// A generation-bound location in the working room.
    Resident(RetainedId<'id>),
    /// The original hash in the checkpoint supplied for this walk.
    Committed(Hash),
}

/// One exact signed original authorized for a local SERVICE client.
/// The original bytes remain borrowed from the resident room or its pinned
/// committed image. This view does not grant a member or transport lease.
pub struct ServiceLocalOriginal<'a, 'id> {
    hash: Hash,
    kind: Kind,
    layout: OriginalLayout,
    padding: Decode,
    bytes: &'a [u8],
    sequence: NonZeroU64,
    requested: bool,
    attribution: ServiceAttribution<'id>,
    is_sender: bool,
}

impl<'a, 'id> ServiceLocalOriginal<'a, 'id> {
    /// Exact signed message hash.
    pub const fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Signed outer envelope kind.
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Admitted signed-body and outer-padding layouts.
    pub const fn layout(&self) -> OriginalLayout {
        self.layout
    }

    /// Original transport padding policy.
    pub const fn padding(&self) -> Decode {
        self.padding
    }

    /// Exact signed Messenger bytes, including stored outer padding.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Stable acceptance order in this room.
    pub const fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }

    /// Whether the original was admitted in response to a request.
    pub const fn requested(&self) -> bool {
        self.requested
    }

    /// Original signer and epoch with the current successor context.
    /// An archive-only row cannot produce a source or member capability.
    pub const fn attribution(&self) -> ServiceAttribution<'id> {
        self.attribution
    }

    /// Whether the recipient owns the actual current sender session. A
    /// committed row can describe this relation without granting a lease.
    pub const fn is_sender(&self) -> bool {
        self.is_sender
    }
}

#[derive(Clone, Copy)]
enum Provenance<'id> {
    Resident(Option<Source<'id>>),
    Committed,
}

impl<'id> Provenance<'id> {
    const fn source(self) -> Option<Source<'id>> {
        match self {
            Self::Resident(source) => source,
            Self::Committed => None,
        }
    }
}

struct AttributionSubject<'id> {
    auth: Authentication,
    epoch: Hash,
    provenance: Provenance<'id>,
}

pub(super) struct AttributedOriginal<'id> {
    pub(super) route: ServiceAttribution<'id>,
    pub(super) bounds: Option<SessionReadBounds>,
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Describe a working original using its exact signer and latest lineage context.
    /// The selected room history supplies retired signing generations. No original
    /// bytes or inner ciphertext are needed for this lookup.
    ///
    /// # Errors
    /// Refuses an invalid room or history, an unresolved signature, or inconsistent
    /// signing lineage.
    pub fn service_attribution(
        &self,
        room: Room<'id>,
        hash: &Hash,
        archive: Option<CommittedRoomHistory<'_, '_>>,
    ) -> Result<ServiceAttribution<'id>, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let room = self.check_room(room)?;
        self.check_service_history(room, archive)?;
        let row = self.rooms.get(room)?;
        let node = row
            .history
            .get(row.find_node(hash).ok_or(Fault::NotFound)?)?;
        let sessions = archive
            .as_ref()
            .map(CommittedRoomHistory::sessions)
            .unwrap_or_default();
        Ok(self.resident_attribution(room, row, node, sessions)?.route)
    }

    /// Whether a local client has this authentic original message's history
    /// right. No current Contact.key is substituted for an old author snapshot.
    pub fn service_may_read(&self, source: Source<'id>, hash: &Hash) -> Result<bool, Error> {
        let principal = self.service_client(source)?;
        let row = self.rooms.get(source.room)?;
        let node = row
            .history
            .get(row.find_node(hash).ok_or(Fault::NotFound)?)?;
        Ok(client_may_read(
            row,
            principal,
            node.kind,
            node.auth.map(|_| node.sequence),
        ))
    }

    /// Actual current-session sender relation for the official SENT flag.
    /// Historical ownership and current Contact aliases do not manufacture it.
    pub fn service_is_sender(&self, source: Source<'id>, hash: &Hash) -> Result<bool, Error> {
        let Some(member) = self.service_member(source)? else {
            return Ok(false);
        };
        let room = self.rooms.get(source.room)?;
        let node = room
            .history
            .get(room.find_node(hash).ok_or(Fault::NotFound)?)?;
        Ok(sender_matches(room, node.auth, Some(member)))
    }

    /// Select authenticated originals for a local GET, following retained
    /// deletion links before checking the caller's current member lineage.
    /// A locally resolved leaf suppresses a missing notice even if the caller
    /// has no right to read it. Recheck delivery permission before sending;
    /// selection does not carry a lease across turns.
    ///
    /// Direct hits and misses need no scratch cells. A deletion walk needs
    /// one per backed room slot and per committed record. If supplied, the
    /// archive must be pinned to the exact checkpoint.
    ///
    /// # Errors
    /// Refuses an invalid client, a mismatched checkpoint or insufficient
    /// workspace, and propagates a visitor failure.
    pub fn visit_service_local_history(
        &self,
        source: Source<'id>,
        hash: &Hash,
        archive: Option<CommittedRoomHistory<'_, '_>>,
        workspace: &mut HistoryWorkspace<'_>,
        mut visit: impl FnMut(ServiceLocalHistoryMatch<'id>) -> Result<(), Error>,
    ) -> Result<ServiceLocalHistory, Error> {
        let principal = self.service_client(source)?;
        let row = self.rooms.get(source.room)?;
        let Some(reader) = history_reader(row, principal) else {
            return Ok(ServiceLocalHistory::NoSession);
        };
        self.check_service_history(source.room, archive)?;
        let history = LayeredHistory::new(row.history_snapshot(), archive)?;
        let resolved = visit_history_leaves(history, hash, workspace, |leaf| match leaf {
            HistoryLeaf::Original {
                id,
                facts,
                sequence,
            } if reader_may_read(row, reader, facts.kind, Some(sequence.get())) => {
                let selected = match history.location(id)? {
                    HistoryLocation::Resident(at) => ServiceLocalHistoryMatch::Resident(
                        RetainedId::from_resident(self.event_room(source.room), at),
                    ),
                    HistoryLocation::Committed(_) => {
                        ServiceLocalHistoryMatch::Committed(facts.hash)
                    }
                };
                visit(selected)
            }
            _ => Ok(()),
        })?;
        Ok(if resolved {
            ServiceLocalHistory::Resolved
        } else {
            ServiceLocalHistory::Missing
        })
    }

    /// Read one original for local GET or RECENT after checking the client's
    /// current member lineage. A resident observation always takes precedence,
    /// including a tombstone or an original still awaiting authentication.
    ///
    /// The native owner must pin the exact committed checkpoint. An image
    /// with the same generation or watermark alone is not sufficient. Archive
    /// coordinates are never promoted to live capabilities.
    ///
    /// Returns no original when an observed row has no deliverable bytes or
    /// access is denied, including when a TALK falls outside the subscription.
    /// This method does not apply signed REQUEST permissions.
    ///
    /// # Errors
    /// Refuses an invalid client or checkpoint, a missing hash, and an
    /// incomplete or inconsistent original authentication or payload.
    pub fn service_local_original<'a>(
        &'a self,
        source: Source<'id>,
        hash: &Hash,
        archive: Option<CommittedRoomHistory<'a, '_>>,
    ) -> Result<Option<ServiceLocalOriginal<'a, 'id>>, Error> {
        let principal = self.service_client(source)?;
        let row = self.rooms.get(source.room)?;
        self.check_service_history(source.room, archive)?;
        let sessions = archive
            .as_ref()
            .map(CommittedRoomHistory::sessions)
            .unwrap_or_default();
        if let Some(at) = row.find_node(hash) {
            let node = row.history.get(at)?;
            if !node.has_original()
                || matches!(node.phase, MessagePhase::Deleted | MessagePhase::Rejected)
                || !client_may_read(row, principal, node.kind, node.auth.map(|_| node.sequence))
            {
                return Ok(None);
            }
            let attribution = self
                .resident_attribution(source.room, row, node, sessions)?
                .route;
            let member = self.service_member(source)?;
            if node.kind == Kind::TALK {
                let Some(member) = member else {
                    return Ok(None);
                };
                let discourse = node.discourse.as_ref().ok_or(Fault::Conflict)?;
                if !self.may_deliver_talk(member, discourse, node.timestamp)? {
                    return Ok(None);
                }
            }
            let is_sender = sender_matches(row, node.auth, member);
            let bytes = if let Some(range) = node.archived_original() {
                archive.ok_or(Fault::NotReady)?.retained_original(range)?
            } else {
                node.original(&self.frames)?.ok_or(Fault::Conflict)?
            };
            return Ok(Some(ServiceLocalOriginal {
                hash: node.hash,
                kind: node.kind,
                layout: node.layout,
                padding: node.padding,
                bytes,
                sequence: NonZeroU64::new(node.sequence).ok_or(Fault::Conflict)?,
                requested: node.requested,
                attribution,
                is_sender,
            }));
        }

        let Some(cold) = archive.ok_or(Fault::NotFound)?.local_original(hash)? else {
            return Ok(None);
        };
        let kind = cold.original.kind();
        if !client_may_read(row, principal, kind, Some(cold.sequence.get())) {
            return Ok(None);
        }
        self.committed_local_delivery(
            source.room,
            row,
            cold,
            self.service_member(source)?,
            sessions,
        )
        .map(Some)
    }

    /// Read an absent working original for a previously selected signed REQUEST
    /// reply. The request must still be live on this exact client source, and
    /// the selected hash and sequence must still be authorized by its signed
    /// target. Current local GET permissions are separate.
    ///
    /// # Errors
    /// Rejects an invalid client, an inconsistent checkpoint or original, and
    /// a request whose signer or source cannot authorize this history.
    pub fn service_requested_detached_original<'a>(
        &'a self,
        request: ServiceRequestAuthority<'id>,
        (hash, sequence): (&Hash, NonZeroU64),
        archive: CommittedRoomHistory<'a, '_>,
        workspace: &mut HistoryWorkspace<'_>,
    ) -> Result<Option<ServiceLocalOriginal<'a, 'id>>, Error> {
        let source = request.source();
        self.service_client(source)?;
        let row = self.rooms.get(source.room)?;
        self.check_service_history(source.room, Some(archive))?;
        if row.find_node(hash).is_some() {
            return Ok(None);
        }
        let mut authorized = false;
        self.visit_service_request_history(request, Some(archive), workspace, |item| {
            authorized |= match item {
                ServiceHistoryItem::Committed {
                    sequence: actual,
                    original,
                } => actual == sequence && original.hash() == hash,
                #[cfg(feature = "alloc")]
                ServiceHistoryItem::Detached(answer) => {
                    let original = answer.selected();
                    original.sequence() == sequence && original.hash() == hash
                }
                _ => false,
            };
            Ok(())
        })?;
        if !authorized {
            return Ok(None);
        }
        match archive.detached_local_original(hash)? {
            Some(cold) => self
                .committed_local_delivery(
                    source.room,
                    row,
                    cold,
                    self.service_member(source)?,
                    archive.sessions(),
                )
                .map(Some),
            None => Ok(None),
        }
    }

    /// Resolve a selected bootstrap control for a live application source.
    /// SENT is derived from the recipient's current session. Archived
    /// attribution never becomes a live source or member capability.
    ///
    /// # Errors
    /// Rejects an invalid client, a foreign checkpoint, or inconsistent
    /// archived attribution.
    pub fn service_detached_app_bootstrap_original<'a>(
        &self,
        recipient: Source<'id>,
        hash: &Hash,
        archive: CommittedRoomHistory<'a, '_>,
    ) -> Result<Option<ServiceLocalOriginal<'a, 'id>>, Error> {
        let member = self.service_member(recipient)?;
        let row = self.rooms.get(recipient.room)?;
        let Some(cold) = self.detached_bootstrap_original(
            recipient.room,
            row,
            hash,
            archive,
            super::ServiceBootstrap::includes,
        )?
        else {
            return Ok(None);
        };
        self.committed_local_delivery(recipient.room, row, cold, member, archive.sessions())
            .map(Some)
    }

    /// Resolve a selected bootstrap control for the room's live peer tunnel.
    /// The host checks the tunnel before lending the page; only the original
    /// wire bytes and their layout are needed for peer delivery.
    ///
    /// # Errors
    /// Rejects a foreign room or checkpoint and inconsistent original data.
    pub fn service_detached_peer_bootstrap_original<'a>(
        &self,
        room: Room<'id>,
        hash: &Hash,
        archive: CommittedRoomHistory<'a, '_>,
    ) -> Result<Option<CommittedServiceOriginal<'a>>, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let at = self.check_room(room)?;
        let row = self.rooms.get(at)?;
        Ok(self
            .detached_bootstrap_original(
                at,
                row,
                hash,
                archive,
                super::ServiceBootstrap::includes_peer,
            )?
            .map(|cold| cold.original))
    }

    fn detached_bootstrap_original<'a>(
        &self,
        at: Slot,
        row: &RoomRow<'id>,
        hash: &Hash,
        archive: CommittedRoomHistory<'a, '_>,
        includes: fn(Kind) -> bool,
    ) -> Result<Option<ArchivedLocalOriginal<'a>>, Error> {
        self.check_service_history(at, Some(archive))?;
        if row.find_node(hash).is_some() {
            return Ok(None);
        }
        Ok(archive
            .detached_local_original(hash)?
            .filter(|cold| includes(cold.original.kind())))
    }

    /// Lend the original selected by a queued local GET. Authorize against
    /// the original requester; the destination determines only its SENT flag.
    ///
    /// # Errors
    /// Rejects a stale requester or destination, a foreign room or checkpoint,
    /// and inconsistent original attribution.
    pub fn service_detached_get_original<'a>(
        &self,
        requester: Source<'id>,
        recipient: Source<'id>,
        hash: &Hash,
        archive: CommittedRoomHistory<'a, '_>,
    ) -> Result<Option<ServiceLocalOriginal<'a, 'id>>, Error> {
        let principal = self.service_client(requester)?;
        if requester.room != recipient.room {
            return Err(Fault::StaleGeneration.into());
        }
        let member = self.service_member(recipient)?;
        let room = self.rooms.get(requester.room)?;
        self.check_service_history(requester.room, Some(archive))?;
        if room.find_node(hash).is_some() {
            return Ok(None);
        }
        let Some(cold) = archive.detached_local_original(hash)? else {
            return Ok(None);
        };
        if !client_may_read(
            room,
            principal,
            cold.original.kind(),
            Some(cold.sequence.get()),
        ) {
            return Ok(None);
        }
        self.committed_local_delivery(requester.room, room, cold, member, archive.sessions())
            .map(Some)
    }

    fn committed_local_delivery<'a>(
        &self,
        room: Slot,
        row: &RoomRow<'id>,
        cold: ArchivedLocalOriginal<'a>,
        member: Option<MemberSession<'id>>,
        sessions: ArchivedSessions<'_>,
    ) -> Result<ServiceLocalOriginal<'a, 'id>, Error> {
        let attribution = self
            .committed_attribution(room, row, &cold, sessions)?
            .route;
        Ok(ServiceLocalOriginal {
            hash: *cold.original.hash(),
            kind: cold.original.kind(),
            layout: cold.original.layout(),
            padding: cold.original.padding(),
            bytes: cold.original.bytes(),
            sequence: cold.sequence,
            requested: cold.requested,
            attribution,
            is_sender: sender_matches(row, Some(cold.auth), member),
        })
    }

    pub(super) fn committed_attribution(
        &self,
        room: Slot,
        row: &RoomRow<'id>,
        cold: &ArchivedLocalOriginal<'_>,
        sessions: ArchivedSessions<'_>,
    ) -> Result<AttributedOriginal<'id>, Error> {
        let kind = cold.original.kind();
        check_attribution_ready(kind, true, cold.semantic_applied)?;
        cold.original
            .layout()
            .check_signer(cold.auth.public, cold.auth.peer)?;
        self.attribute_original(
            room,
            row,
            AttributionSubject {
                auth: cold.auth,
                epoch: cold.epoch,
                provenance: Provenance::Committed,
            },
            sessions,
        )
    }

    pub(super) fn resident_attribution(
        &self,
        room: Slot,
        row: &RoomRow<'id>,
        node: &Node,
        sessions: ArchivedSessions<'_>,
    ) -> Result<AttributedOriginal<'id>, Error> {
        let auth = node.auth.ok_or(Fault::NotReady)?;
        check_attribution_ready(node.kind, node.epoch_indexed, node.semantic_applied)?;
        self.attribute_original(
            room,
            row,
            AttributionSubject {
                auth,
                epoch: node.epoch,
                provenance: Provenance::Resident(node.origin.live(self.instance)),
            },
            sessions,
        )
    }

    fn attribute_original(
        &self,
        room: Slot,
        row: &RoomRow<'id>,
        subject: AttributionSubject<'id>,
        sessions: ArchivedSessions<'_>,
    ) -> Result<AttributedOriginal<'id>, Error> {
        let AttributionSubject {
            auth,
            epoch,
            provenance,
        } = subject;
        let source = provenance.source();
        if let Some(peer) = auth.peer {
            if matches!(provenance, Provenance::Committed)
                && (auth.owner.is_some()
                    || auth.session.is_some()
                    || auth.public[..4] != wire::KeyType::Eddsa.value().to_be_bytes()
                    || auth.public[4..] != peer)
            {
                return Err(Fault::Authentication.into());
            }
            let sender = hash512(&peer);
            return Ok(AttributedOriginal {
                route: ServiceAttribution {
                    source,
                    sender,
                    context: sender,
                    member: None,
                    peer: true,
                    epoch,
                },
                bounds: None,
            });
        }
        let original = row.historical_signer(auth, sessions)?;
        let latest_id = if original.terminal {
            original.id
        } else {
            row.latest_session(original.owner.session, sessions)?.id
        };
        let digest = hash512(&latest_id);
        let mut context = row.key;
        for (value, part) in context.iter_mut().zip(digest) {
            *value ^= part;
        }
        Ok(AttributedOriginal {
            route: ServiceAttribution {
                source,
                sender: hash512(&auth.public),
                context,
                member: match provenance {
                    Provenance::Resident(_) => {
                        original.working.map(|slot| self.member_id(room, slot))
                    }
                    Provenance::Committed => None,
                },
                peer: false,
                epoch,
            },
            bounds: Some(original.bounds),
        })
    }
}

fn check_attribution_ready(
    kind: Kind,
    epoch_indexed: bool,
    semantic_applied: bool,
) -> Result<(), Error> {
    if !epoch_indexed || kind == Kind::JOIN && !semantic_applied {
        return Err(Fault::NotReady.into());
    }
    Ok(())
}

fn client_may_read(
    room: &RoomRow<'_>,
    (public, id): (PublicKey, ShortHash),
    kind: Kind,
    sequence: Option<u64>,
) -> bool {
    history_reader(room, (public, id))
        .is_some_and(|current| reader_may_read(room, current, kind, sequence))
}

fn history_reader<'room>(
    room: &'room RoomRow<'_>,
    (public, id): (PublicKey, ShortHash),
) -> Option<&'room SessionRow> {
    room.sessions.iter().find_map(|(_, member)| {
        (member.public == public && member.id == id && member.has_live_authority())
            .then_some(member)
    })
}

fn reader_may_read(
    room: &RoomRow<'_>,
    current: &SessionRow,
    kind: Kind,
    sequence: Option<u64>,
) -> bool {
    graph::epoch_kind(kind)
        || sequence.is_some_and(|sequence| {
            // A retired predecessor shares the live session's opening cursor
            // and can only narrow its interval with a completion cursor.
            graph::knows_sequence(current, sequence)
                || (current.key.generation() > 1 && {
                    let owner = graph::owner(current);
                    room.sessions.iter().any(|(_, old)| {
                        owner.covers(graph::owner(old)) && graph::knows_sequence(old, sequence)
                    })
                })
        })
}

fn sender_matches(
    room: &RoomRow<'_>,
    auth: Option<Authentication>,
    member: Option<MemberSession<'_>>,
) -> bool {
    let (Some(auth), Some(member)) = (auth, member) else {
        return false;
    };
    room.sessions.get(member.slot).is_ok_and(|row| {
        auth.peer.is_none() && auth.owner == Some(graph::owner(row)) && auth.public == row.public
    })
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{
        CommittedArchive, HistoryCell, Instance, OwnedBytes, SensitiveBuffer, SessionPhase,
        SourceRole,
        archive::ArchiveHistoryCell,
        crypto::signature::{SigningHeader, message_hash},
        model::{node, session, structural_core},
        state::NodeOrigin,
    };
    use alloc::vec::Vec;
    use gnunet_identity::SecretKey;
    use gnunet_types::AbsoluteTime;
    use wire::{
        body::{Body, Text},
        message::Message,
        padding::Encode,
        profile::Profile,
    };
    use zeroize::Zeroizing;

    struct Checkpoint(Zeroizing<Vec<u8>>);

    impl CommittedArchive for Checkpoint {
        fn generation(&self) -> u64 {
            1
        }

        fn expose_committed(&self) -> &[u8] {
            self.0.as_slice()
        }
    }

    fn signing_key(seed: u8) -> Result<SecretKey, Error> {
        let mut bytes = Zeroizing::new([seed; 36]);
        bytes[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
        Ok(SecretKey::from_serialized(&bytes[..])?)
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert local GET classification and deduplication over a deletion graph"
    )]
    fn local_get_walks_both_branches_and_only_visits_shared_history_once() -> Result<(), Error> {
        let mut instance = Instance::new();
        let mut core = structural_core(&mut instance)?;
        core.mode = Mode::Service;
        let room = core.room([24; 64], None)?;
        let mut member = session(1, 1)?;
        member.public = signing_key(7)?.public_key()?;
        let source = core.attach_source(room, SourceRole::Client, Decode::Absent, None)?;
        core.bind_service_client(source, member.public, member.id)?;
        let brand = core.instance;
        let row = core.rooms.get_mut(room.slot)?;
        row.sessions.prepare_admission(usize::MAX)?.insert(member);
        row.insert_node(node(brand, 1, 0, 1, 1, 1)?)?;
        for (hash, first, second) in [(2, 1, 9), (3, 1, 0), (4, 2, 3), (5, 9, 0)] {
            let mut child = node(brand, hash, first, 1, 1, hash.into())?;
            child.parents[1] = [second; 64];
            let slot = row.insert_node(child)?;
            row.erase_message(&mut core.frames, slot, None)?;
        }
        let backed = row.history.backed_slots();
        assert!(backed < row.history.logical_limit());
        let original = core.retained_id(room, &[1; 64])?.ok_or(Fault::NotFound)?;

        let mut workspace = HistoryWorkspace::growable(0);
        let mut selected = Vec::new();
        let mut record = |original| {
            selected.push(original);
            Ok(())
        };
        assert_eq!(
            core.visit_service_local_history(source, &[1; 64], None, &mut workspace, &mut record)?,
            ServiceLocalHistory::Resolved
        );
        assert_eq!(
            core.visit_service_local_history(source, &[9; 64], None, &mut workspace, &mut record)?,
            ServiceLocalHistory::Missing
        );
        let mut workspace = HistoryWorkspace::growable(backed);
        for _ in 0..2 {
            assert_eq!(
                core.visit_service_local_history(
                    source,
                    &[4; 64],
                    None,
                    &mut workspace,
                    &mut record,
                )?,
                ServiceLocalHistory::Resolved
            );
            assert_eq!(
                core.visit_service_local_history(
                    source,
                    &[5; 64],
                    None,
                    &mut workspace,
                    &mut record,
                )?,
                ServiceLocalHistory::Missing
            );
        }
        assert_eq!(selected, [ServiceLocalHistoryMatch::Resident(original); 3]);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert the original signing snapshot and absence of live archived authority"
    )]
    fn cold_read_keeps_retired_signer_and_current_lineage_context() -> Result<(), Error> {
        const ROOM_KEY: Hash = [16; 64];
        const EPOCH: Hash = [11; 64];
        const MAXIMUM: usize = 8192;
        const HISTORICAL_ROWS: usize = 1;
        let mut instance = Instance::new();
        let mut core = structural_core(&mut instance)?;
        core.mode = Mode::Service;
        core.configure_local_peer([9; 32])?;
        let room = core.room(ROOM_KEY, None)?;
        let signer = signing_key(7)?;
        let public = signer.public_key()?;
        let successor_public = signing_key(8)?.public_key()?;
        let original_id = [4; 32];
        let successor_id = [5; 32];
        let unrelated_id = [6; 32];
        let author = core.attach_source(room, SourceRole::Client, Decode::Absent, Some(public))?;
        core.bind_service_client(author, public, original_id)?;
        let reader = core.attach_source(
            room,
            SourceRole::Client,
            Decode::Absent,
            Some(successor_public),
        )?;
        core.bind_service_client(reader, successor_public, successor_id)?;
        let unrelated = core.attach_source(
            room,
            SourceRole::Client,
            Decode::Absent,
            Some(successor_public),
        )?;
        core.bind_service_client(unrelated, successor_public, unrelated_id)?;

        let mut bytes = SensitiveBuffer::<512>::new();
        bytes.encode_signed(
            &signer,
            SigningHeader {
                timestamp: AbsoluteTime::UNIX_EPOCH,
                sender_id: &original_id,
                previous: &[0; 64],
            },
            Body::Text {
                text: Text::new(b"original member text")?,
            },
            Profile::LITTLE_255,
            Encode::Absent,
        )?;
        let hash = message_hash(Message::decode(
            bytes.expose(),
            Profile::LITTLE_255,
            Decode::Absent,
        )?);
        let brand = core.instance;
        let row = core.rooms.get_mut(room.slot)?;
        row.sequence = 2;
        row.lineage = 2;
        let mut previous = session(1, 1)?;
        previous.id = original_id;
        previous.public = public;
        previous.hpke = [0; 36];
        previous.phase = SessionPhase::Completed;
        previous.completed_at = Some(1);
        let owner = graph::owner(&previous);
        let original = row.sessions.prepare_admission(usize::MAX)?.insert(previous);

        let mut latest = session(1, 2)?;
        latest.id = successor_id;
        latest.public = successor_public;
        latest.hpke = [0; 36];
        latest.known_from = 2;
        row.sessions.prepare_admission(usize::MAX)?.insert(latest);
        row.sessions.get_mut(original)?.transition =
            Some(crate::state::SessionTransition { anchor: [2; 64] });

        let mut other = session(2, 1)?;
        other.id = unrelated_id;
        other.public = successor_public;
        other.hpke = [0; 36];
        other.known_from = 2;
        row.sessions.prepare_admission(usize::MAX)?.insert(other);

        let mut original_node = node(brand, 1, 0, 1, 1, 1)?;
        original_node.hash = hash;
        original_node.origin = NodeOrigin::from_source(author, SourceRole::Client);
        original_node.epoch = EPOCH;
        original_node.frame = Some(OwnedBytes::copy_from(bytes.expose())?.into());
        original_node.auth = Some(Authentication {
            owner: Some(owner),
            session: Some(original),
            public,
            peer: None,
        });
        let at = row.insert_node(original_node)?;
        core.source_stopped(author)?;
        let expected = core.service_attribution(room, &hash, None)?;
        assert_eq!(expected.sender, hash512(&public));
        let successor_digest = hash512(&successor_id);
        assert_eq!(
            expected.context,
            core::array::from_fn(|index| ROOM_KEY[index] ^ successor_digest[index])
        );
        assert!(expected.member.is_some());
        assert!(core.service_may_read(reader, &hash)?);
        assert!(!core.service_may_read(unrelated, &hash)?);

        let checkpoint = Checkpoint(core.prepare_archive(MAXIMUM)?.into_body());
        let mut index = [ArchiveHistoryCell::EMPTY; HISTORICAL_ROWS];
        let committed = CommittedRoomHistory::from_committed(
            &checkpoint,
            core.limits,
            MAXIMUM,
            &ROOM_KEY,
            &mut index,
        )?
        .ok_or(Fault::NotFound)?;
        // Exercise a cold-only row without adding a production eviction path.
        let row = core.rooms.get_mut(room.slot)?;
        row.history.remove(at)?;
        let mut cells =
            alloc::vec![HistoryCell::EMPTY; core.limits.messages_per_room + HISTORICAL_ROWS];
        let mut workspace = HistoryWorkspace::from_cells(&mut cells)?;
        let mut answer = None;
        assert_eq!(
            core.visit_service_local_history(
                reader,
                &hash,
                Some(committed),
                &mut workspace,
                |seen| {
                    assert!(answer.replace(seen).is_none());
                    Ok(())
                }
            )?,
            ServiceLocalHistory::Resolved
        );
        assert_eq!(answer, Some(ServiceLocalHistoryMatch::Committed(hash)));
        let mut delivered_to_unrelated = false;
        assert_eq!(
            core.visit_service_local_history(
                unrelated,
                &hash,
                Some(committed),
                &mut workspace,
                |_| {
                    delivered_to_unrelated = true;
                    Ok(())
                }
            )?,
            ServiceLocalHistory::Resolved
        );
        assert!(
            !delivered_to_unrelated,
            "an unrelated lineage must not learn the original hash"
        );
        assert!(
            core.service_local_original(author, &hash, Some(committed))
                .is_err()
        );
        assert!(
            core.service_local_original(unrelated, &hash, Some(committed))?
                .is_none()
        );
        let delivered = core
            .service_local_original(reader, &hash, Some(committed))?
            .ok_or(Fault::NotFound)?;
        let actual = delivered.attribution();
        assert_eq!(actual.sender, expected.sender);
        assert_eq!(actual.context, expected.context);
        assert_eq!(actual.epoch, EPOCH);
        assert!(actual.source.is_none() && actual.member.is_none());
        assert!(!actual.peer && !delivered.is_sender());
        assert_eq!(delivered.sequence(), NonZeroU64::MIN);
        assert_eq!(delivered.bytes(), bytes.expose());
        Ok(())
    }
}
