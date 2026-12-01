//! Detached row eligibility and original signing authority.

use super::super::MessageRecord;
use crate::{
    Error, Hash, MessagePhase, OriginalSigner, SourceRole,
    graph::{discourse_kind, epoch_kind, peer_kind},
    state::{Authentication, Node},
    wire::{KeyType, envelope::Kind},
};
use gnunet_types::Error as Fault;

#[derive(Clone, Copy)]
pub(crate) struct DetachedKind(Kind);

impl DetachedKind {
    pub(crate) const fn of(kind: Kind) -> Option<Self> {
        if kind.is_known() {
            Some(Self(kind))
        } else {
            None
        }
    }

    pub(crate) fn signer(self, auth: Authentication) -> Result<OriginalSigner, Error> {
        match auth.peer {
            Some(peer)
                if peer_kind(self.0)
                    && auth.owner.is_none()
                    && auth.session.is_none()
                    && auth.public[..4] == KeyType::Eddsa.value().to_be_bytes()
                    && auth.public[4..] == peer =>
            {
                Ok(OriginalSigner::Peer(peer))
            }
            None if !peer_kind(self.0)
                && (auth.owner.is_some() || (self.0 == Kind::JOIN && auth.session.is_none())) =>
            {
                Ok(OriginalSigner::Member(auth.public))
            }
            _ => Err(Fault::Authentication.into()),
        }
    }

    pub(in crate::archive) const fn is_deletable(self) -> bool {
        !discourse_kind(self.0) && !peer_kind(self.0) && !epoch_kind(self.0)
    }

    pub(in crate::archive) const fn retains_epoch_alias(self) -> bool {
        !discourse_kind(self.0)
    }

    fn supports_phase(self, phase: MessagePhase, semantic_applied: bool) -> bool {
        match phase {
            MessagePhase::Applied => semantic_applied && !discourse_kind(self.0),
            MessagePhase::Rejected => !semantic_applied && !discourse_kind(self.0),
            MessagePhase::Deleted => self.is_deletable() || discourse_kind(self.0),
            _ => false,
        }
    }

    fn check_graph_shape(
        self,
        parents: &[Hash; 2],
        references: &[Hash; 3],
        frontier: bool,
    ) -> bool {
        let zero = [0; 64];
        if (self.0 != Kind::MERGE && parents[1] != zero)
            || (matches!(self.0, Kind::INFO | Kind::REQUEST) && frontier)
        {
            return false;
        }
        let used = match self.0 {
            Kind::MERGE | Kind::GROUP => 2,
            Kind::JOIN
            | Kind::LEAVE
            | Kind::REQUEST
            | Kind::DELETION
            | Kind::TRANSCRIPT
            | Kind::TAG
            | Kind::APPEAL
            | Kind::ACCESS
            | Kind::AUTHORIZATION => 1,
            _ => 0,
        };
        references[used..].iter().all(|hash| *hash == zero)
    }

    fn check_source(self, signer: OriginalSigner, source: SourceRole) -> Result<(), Error> {
        match (signer, source) {
            (OriginalSigner::Peer(peer), SourceRole::ServiceSigner(local)) if peer == local => {
                Ok(())
            }
            (OriginalSigner::Peer(peer), SourceRole::Peer(remote)) if self.0 == Kind::INFO => {
                if peer == remote {
                    Ok(())
                } else {
                    Err(Fault::Authentication.into())
                }
            }
            (OriginalSigner::Peer(_) | OriginalSigner::Member(_), SourceRole::Peer(_))
            | (OriginalSigner::Member(_), SourceRole::Client) => Ok(()),
            _ => Err(Fault::Authentication.into()),
        }
    }

    pub(super) fn validate_record(row: &MessageRecord<'_>) -> Result<(), Error> {
        let kind = Self::of(row.kind).ok_or(Fault::Malformed)?;
        let deletion = match (row.phase, row.delete_at, row.deleted_by) {
            (_, None, None) => true,
            (MessagePhase::Deleted, _, _) | (_, Some(_), Some(_)) => kind.is_deletable(),
            _ => false,
        };
        if !kind.supports_phase(row.phase, row.semantic_applied)
            || !deletion
            || row.kind != row.semantic_kind
            || !row.complete
            || row.discourse.is_some()
            || row.transcript.is_some()
            || row.private_recipient.is_some()
            || row.cipher_layout.is_some()
            || row.plain_layout.is_some()
            || row.transcript_layout.is_some()
            || row.identifier_order.is_some()
            || !kind.check_graph_shape(&row.parents, &row.references, row.frontier_applied)
        {
            return Err(Fault::Malformed.into());
        }
        let signer = kind.signer(row.auth())?;
        kind.check_source(signer, row.provenance.role)
    }
}

pub(in crate::archive) fn detachable_kind(node: &Node) -> Option<DetachedKind> {
    let kind = DetachedKind::of(node.kind)?;
    if !node.graph_work_is_finished()
        || !kind.supports_phase(node.phase, node.semantic_applied)
        || node.cipher_layout.is_some()
        || node.plain_layout.is_some()
        || node.transcript_layout.is_some()
        || node.identifier_order.is_some()
        || !kind.check_graph_shape(&node.parents, &node.references, node.frontier_applied)
    {
        return None;
    }
    let signer = kind.signer(node.auth?).ok()?;
    kind.check_source(signer, node.origin.provenance().role)
        .ok()?;
    let settled = if node.phase == MessagePhase::Deleted {
        !node.has_original()
    } else {
        node.has_original() && node.delete_at.is_none() && node.deleted_by.is_none()
    };
    settled.then_some(kind)
}
