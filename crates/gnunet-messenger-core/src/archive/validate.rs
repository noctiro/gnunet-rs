//! Structural/resource validation plus actual retained raw signature rechecks.
//! Deleted payload metadata relies on the explicit trusted owned-store contract;
//! checksum and an ArchivedFact are never described as new network signatures.
mod dag;
mod pages;
mod sessions;

use super::{MessageRecord, has_client_message_state, sessions::TransitionProof};
use crate::{
    Core, Error, Hash, MessagePhase, OriginalLayout, Slot, SourceObservation, SourceRole, crypto,
    epoch::{EpochMutation, members::MemberSet},
    state::{Authentication, PeerRow, RoomRow},
    wire,
};
use gnunet_types::Error as Fault;

pub use dag::ArchiveGraphCell;
pub(super) use dag::DagWorkspace;
pub use pages::CommittedGraphPages;
use pages::RoomGraph;

struct SignedFacts<'row> {
    hash: &'row Hash,
    kind: wire::envelope::Kind,
    timestamp: u64,
    parents: &'row [Hash; 2],
    references: &'row [Hash; 3],
}

fn check_original(
    message: wire::message::Message<'_>,
    facts: SignedFacts<'_>,
    auth: Authentication,
) -> Result<(), Error> {
    let header = message.header();
    if &crypto::signature::message_hash(message) != facts.hash
        || header.kind != facts.kind
        || header.timestamp.as_micros() != facts.timestamp
        || header.previous != &facts.parents[0]
    {
        return Err(Fault::Authentication.into());
    }
    let second = if let wire::body::Body::Merge { previous, .. } = message.body() {
        *previous
    } else {
        [0; 64]
    };
    if facts.parents[1] != second || facts.references != &crate::ingest::references(message.body())
    {
        return Err(Fault::Malformed.into());
    }
    if let Some(peer) = auth.peer {
        crypto::signature::verify_peer(message, &peer)?;
    } else {
        crypto::signature::verify_member(message, wire::PublicKey::new(&auth.public)?)?;
    }
    Ok(())
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    pub(super) fn validate_archive_using(
        &self,
        historical_peer: Option<[u8; 32]>,
        mut graph: DagWorkspace<'_>,
        paged_image: Option<&[u8]>,
        pages: CommittedGraphPages<'_, '_>,
    ) -> Result<(), Error> {
        let own_signers = self.own_signers.peers();
        if own_signers.len() > self.limits.own_signers
            || historical_peer.is_some_and(|peer| !self.is_own_signer(&peer))
            || (historical_peer.is_none() && !own_signers.is_empty())
        {
            return Err(Fault::Authentication.into());
        }
        pages.check_directory(&self.rooms)?;
        for (room_slot, room) in self.rooms.iter() {
            if room.sources.len() != 0
                || room.operations.len() != 0
                || room.queues.has_recipient_keys()
                || room.joined
                || room.local_public.is_some()
            {
                return Err(Fault::Malformed.into());
            }
            let history = RoomGraph::new(room, pages)?;
            graph.check_unique_sequences(history.width(), history.sequences())?;
            self.check_sessions(room, &history, paged_image)?;
            history.check_indexed_authors()?;
            for (_, n) in room.history.iter() {
                if has_client_message_state(n) {
                    return Err(Fault::Malformed.into());
                }
                let Some(auth) = n.auth else {
                    return Err(Fault::Authentication.into());
                };
                if !n.origin.is_archived() || !n.epoch_indexed || n.parents.contains(&n.hash) {
                    return Err(Fault::Malformed.into());
                }
                if auth.owner.is_some() {
                    room.historical_signer(auth, history.sessions())?;
                }
                self.check_archive_attribution(
                    room_slot,
                    auth,
                    n.layout,
                    n.origin.provenance(),
                    n.meta.sender_hash.as_ref(),
                )?;
                if let Some(layout) = n.cipher_layout {
                    layout.validate()?;
                }
                if let Some(layout) = n.plain_layout {
                    layout.validate()?;
                }
                if let Some(layout) = n.transcript_layout {
                    layout.validate()?;
                }
                let original = if let Some(range) = n.archived_original() {
                    if !n.can_archive_original() {
                        return Err(Fault::Malformed.into());
                    }
                    Some(range.in_image(paged_image.ok_or(Fault::Malformed)?)?)
                } else {
                    n.original(&self.frames)?
                };
                if let Some(raw) = original {
                    if n.phase == MessagePhase::Deleted {
                        return Err(Fault::Malformed.into());
                    }
                    check_original(
                        n.decode_original(raw)?,
                        SignedFacts {
                            hash: &n.hash,
                            kind: n.kind,
                            timestamp: n.timestamp,
                            parents: &n.parents,
                            references: &n.references,
                        },
                        auth,
                    )?;
                } else if n.phase != MessagePhase::Deleted {
                    return Err(Fault::Malformed.into());
                }
                let expected_alias = (!crate::graph::discourse_kind(n.kind)).then_some(n.epoch);
                if room.alias(&n.hash) != expected_alias {
                    return Err(Fault::Malformed.into());
                }
            }
            for record in history.borrowed_rows() {
                let record = record?;
                if record.owner.is_some() {
                    room.historical_signer(record.auth(), history.sessions())?;
                }
                self.check_detached_record(room_slot, room, &record)?;
            }
            // Linear bounded adjacency/Kahn walk. Missing ancestors remain
            // lookup targets; known-node and epoch cycles are refused independently.
            graph.check(history.width(), history.edges())?;
            graph.check(history.width(), history.epoch_edges())?;
            for hash in room.history.frontier() {
                let at = room.find_node(hash).ok_or(Fault::Malformed)?;
                if *hash == [0; 64] || crate::graph::discourse_kind(room.history.get(at)?.kind) {
                    return Err(Fault::Malformed.into());
                }
            }
            for (_, e) in room.epochs.iter() {
                let node = room
                    .history
                    .get(room.find_node(&e.hash).ok_or(Fault::Malformed)?)?;
                if !crate::graph::epoch_kind(node.kind) || e.parents.contains(&e.hash) {
                    return Err(Fault::Malformed.into());
                }
                if node.frame.is_some() {
                    let body = node.body(&self.frames)?;
                    match (e.mutation, body) {
                        (EpochMutation::Join(c), wire::body::Body::Join { epoch, .. }) => {
                            if e.parents != [*epoch, [0; 64]]
                                || node
                                    .auth
                                    .and_then(|a| a.owner)
                                    .is_none_or(|o| o.contact != c)
                            {
                                return Err(Fault::Authentication.into());
                            }
                        }
                        (EpochMutation::Leave(c), wire::body::Body::Leave { epoch }) => {
                            if e.parents != [*epoch, [0; 64]]
                                || node
                                    .auth
                                    .and_then(|a| a.owner)
                                    .is_none_or(|o| o.contact != c)
                            {
                                return Err(Fault::Authentication.into());
                            }
                        }
                        (
                            EpochMutation::Merge,
                            wire::body::Body::Merge {
                                first_epoch,
                                second_epoch,
                                ..
                            },
                        ) => {
                            if e.parents != [*first_epoch, *second_epoch] {
                                return Err(Fault::Malformed.into());
                            }
                        }
                        _ => return Err(Fault::Malformed.into()),
                    }
                } else {
                    match e.mutation {
                        EpochMutation::Join(c) if node.kind == wire::envelope::Kind::JOIN => {
                            if node
                                .auth
                                .and_then(|a| a.owner)
                                .is_none_or(|o| o.contact != c)
                            {
                                return Err(Fault::Authentication.into());
                            }
                        }
                        EpochMutation::Leave(c) if node.kind == wire::envelope::Kind::LEAVE => {
                            if node
                                .auth
                                .and_then(|a| a.owner)
                                .is_none_or(|o| o.contact != c)
                            {
                                return Err(Fault::Authentication.into());
                            }
                        }
                        EpochMutation::Merge if node.kind == wire::envelope::Kind::MERGE => {}
                        _ => return Err(Fault::Malformed.into()),
                    }
                }
                if let Some(members) = &e.members {
                    room.validate_epoch_members(
                        e.parents,
                        e.mutation,
                        MemberSet::Cells(room.member_arena.cells(members)),
                        self.limits.sessions_per_room,
                        history.epochs(),
                    )?;
                }
            }
            for epoch in history.epochs().facts() {
                let epoch = epoch?;
                if let EpochMutation::Join(contact) | EpochMutation::Leave(contact) = epoch.mutation
                {
                    self.contacts.check_issued(contact)?;
                }
                for contact in epoch.members.contacts() {
                    self.contacts.check_issued(contact)?;
                }
                room.validate_epoch_members(
                    epoch.parents,
                    epoch.mutation,
                    epoch.members,
                    self.limits.sessions_per_room,
                    history.epochs(),
                )?;
            }
            if room.subscriptions.len() != 0 {
                return Err(Fault::Malformed.into());
            }
            if room.queues.peers.iter().any(PeerRow::is_announced) {
                return Err(Fault::Malformed.into());
            }
        }
        Ok(())
    }

    fn check_archive_attribution(
        &self,
        room_slot: Slot,
        auth: Authentication,
        layout: OriginalLayout,
        provenance: SourceObservation,
        sender: Option<&Hash>,
    ) -> Result<(), Error> {
        if let Some(o) = auth.owner {
            self.contacts.check_issued(o.contact)?;
        } else if auth.session.is_some() {
            return Err(Fault::Malformed.into());
        }
        if let Some(peer) = auth.peer
            && (auth.owner.is_some()
                || auth.session.is_some()
                || auth.public[..4] != wire::KeyType::Eddsa.value().to_be_bytes()
                || auth.public[4..] != peer)
        {
            return Err(Fault::Authentication.into());
        }
        layout.check_signer(auth.public, auth.peer)?;
        if provenance.room != room_slot {
            return Err(Fault::Malformed.into());
        }
        if let SourceRole::ServiceSigner(peer) = provenance.role
            && (!self.is_own_signer(&peer) || auth.peer != Some(peer))
        {
            return Err(Fault::Authentication.into());
        }
        if let Some(sender) = sender {
            let expected = if let Some(peer) = auth.peer {
                gnunet_crypto::hash512(&peer)
            } else {
                gnunet_crypto::hash512(&auth.public)
            };
            if sender != &expected {
                return Err(Fault::Authentication.into());
            }
        }
        Ok(())
    }

    pub(super) fn check_detached_record(
        &self,
        room_slot: Slot,
        room: &RoomRow<'_>,
        row: &MessageRecord<'_>,
    ) -> Result<Option<TransitionProof>, Error> {
        if room
            .alias(&row.hash)
            .is_some_and(|epoch| crate::graph::discourse_kind(row.kind) || epoch != row.epoch)
        {
            return Err(Fault::Malformed.into());
        }
        let auth = row.auth();
        self.check_archive_attribution(
            room_slot,
            auth,
            row.layout,
            row.provenance,
            row.meta.sender_hash.as_ref(),
        )?;
        if let Some(message) = row.decode_original()? {
            match message.body() {
                wire::body::Body::Peer { peer }
                    if row.semantic_applied && auth.peer.as_ref() != Some(peer) =>
                {
                    return Err(Fault::Authentication.into());
                }
                wire::body::Body::Join { public_key, .. }
                    if public_key.as_bytes() != &auth.public =>
                {
                    return Err(Fault::Authentication.into());
                }
                _ => (),
            }
            check_original(
                message,
                SignedFacts {
                    hash: &row.hash,
                    kind: row.kind,
                    timestamp: row.timestamp,
                    parents: &row.parents,
                    references: &row.references,
                },
                auth,
            )?;
            return Ok(TransitionProof::from_message(message));
        }
        Ok(None)
    }
}
