//! Accepted public controls used to bootstrap a SERVICE room channel.

use crate::{
    CommittedServiceOriginal, Core, Error, Mode, RetainedPosition, Room, SessionPhase,
    archive::CommittedRoomHistory, graph::session_bound, wire::envelope::Kind,
};
#[cfg(feature = "alloc")]
use crate::{MessagePhase, RetainedId, archive::GraphOriginal};
use gnunet_types::Error as Fault;

/// Room-bound progress through a fixed prefix of the committed graph.
/// Native callers keep the returned successor only after admitting its original.
#[derive(Clone, Copy, Debug)]
pub struct ServiceBootstrap<'id> {
    room: Room<'id>,
    after: u64,
    through: u64,
}

impl<'id> ServiceBootstrap<'id> {
    /// Whether there are no unexamined acceptance sequences in the prefix.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.after == self.through
    }

    /// Whether the still-unexamined acceptance range covers this original.
    #[must_use]
    pub fn covers(self, position: RetainedPosition<'id>) -> bool {
        self.room == position.room()
            && (self.after < position.sequence().get() && position.sequence().get() <= self.through)
    }

    /// Whether a signed outer kind can participate in room bootstrap.
    /// Recipient-specific policy can narrow this set further.
    #[must_use]
    pub const fn includes(kind: Kind) -> bool {
        matches!(
            kind,
            Kind::JOIN
                | Kind::LEAVE
                | Kind::KEY
                | Kind::ID
                | Kind::NAME
                | Kind::PEER
                | Kind::MERGE
                | Kind::CONNECTION
                | Kind::ANNOUNCEMENT
                | Kind::GROUP
        )
    }

    /// Whether a bootstrap original is replayed to peers as well as apps.
    #[must_use]
    pub const fn includes_peer(kind: Kind) -> bool {
        Self::includes(kind) && !matches!(kind, Kind::ANNOUNCEMENT | Kind::GROUP)
    }
}

/// A bootstrap candidate's location, without a lease or access to its bytes.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceBootstrapOriginal<'id> {
    /// The exact generation of a working original.
    Resident(RetainedId<'id>),
    /// The original in the currently selected detached graph.
    Detached(GraphOriginal),
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Capture the acceptance boundary for a new authenticated room channel.
    /// The caller reads originals from the exact checkpoint of this Core.
    ///
    /// # Errors
    /// Refuses client mode and an invalid room generation.
    pub fn service_bootstrap(&self, room: Room<'id>) -> Result<ServiceBootstrap<'id>, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let row = self.rooms.get(self.check_room(room)?)?;
        Ok(ServiceBootstrap {
            room,
            after: 0,
            through: row.sequence,
        })
    }

    /// Examine at most one work quantum of candidate metadata from the working
    /// graph and optionally its current indexed graph. Selection is in stable
    /// acceptance order even when an original changes storage or a slot is reused.
    /// Keep the input cursor when the returned original cannot be admitted.
    /// Owned rooms look up the candidate ranges directly; fixed rooms reuse their
    /// bounded slots without allocating an order table.
    ///
    /// # Errors
    /// Refuses a foreign room, non-indexed checkpoint, or inconsistent history.
    #[cfg(feature = "alloc")]
    pub fn step_service_bootstrap(
        &self,
        mut cursor: ServiceBootstrap<'id>,
        archive: Option<CommittedRoomHistory<'_, '_>>,
        mut select: impl FnMut(Kind, ServiceBootstrapOriginal<'id>) -> bool,
    ) -> Result<
        (
            Option<ServiceBootstrap<'id>>,
            Option<ServiceBootstrapOriginal<'id>>,
        ),
        Error,
    > {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let at = self.check_room(cursor.room)?;
        let row = self.rooms.get(at)?;
        self.check_service_history(at, archive)?;
        let mut resident = row.history.bootstrap_after(cursor.after).peekable();
        let mut detached = archive
            .map(|history| history.bootstrap_after(cursor.after))
            .transpose()?
            .into_iter()
            .flatten()
            .peekable();
        for _ in 0..self.limits.work_per_turn {
            let candidate = resident
                .peek()
                .filter(|row| row.sequence.get() <= cursor.through);
            let cold = detached
                .peek()
                .filter(|(_, original)| original.sequence().get() <= cursor.through);
            if let Some(candidate) = candidate
                && cold.is_none_or(|(_, original)| candidate.sequence <= original.sequence())
            {
                let candidate = resident.next().ok_or(Fault::Conflict)?;
                let node = row.history.get(candidate.slot)?;
                cursor.after = candidate.sequence.get();
                let original = ServiceBootstrapOriginal::Resident(RetainedId::from_slot(
                    cursor.room,
                    candidate.slot,
                ));
                if node.has_original()
                    && node.phase != MessagePhase::Rejected
                    && select(node.kind, original)
                    && self
                        .service_attribution(cursor.room, &node.hash, archive)
                        .is_ok()
                {
                    return Ok(((!cursor.is_empty()).then_some(cursor), Some(original)));
                }
            } else if cold.is_some() {
                let (kind, original) = detached.next().ok_or(Fault::Conflict)?;
                cursor.after = original.sequence().get();
                if row.find_node(original.hash()).is_none() {
                    let original = ServiceBootstrapOriginal::Detached(original);
                    if select(kind, original) {
                        return Ok(((!cursor.is_empty()).then_some(cursor), Some(original)));
                    }
                }
            } else {
                return Ok((None, None));
            }
        }
        Ok(((!cursor.is_empty()).then_some(cursor), None))
    }

    /// Select the next applied original for a current routing announcement or
    /// unfinished member lineage in acceptance order. A withdrawn or superseded
    /// PEER cannot be offered, even if it was current at the captured boundary.
    /// Originals may move to graph pages between sends without moving the cursor.
    /// The cursor and exact checkpoint must belong to the same live room owner.
    /// No archived original can grant a live source or replay a state transition.
    ///
    /// # Errors
    /// Refuses an invalid cursor, a different checkpoint or inconsistent attribution.
    pub fn service_bootstrap_next<'a>(
        &'a self,
        cursor: ServiceBootstrap<'id>,
        archive: CommittedRoomHistory<'a, '_>,
    ) -> Result<Option<(ServiceBootstrap<'id>, CommittedServiceOriginal<'a>)>, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        let at = self.check_room(cursor.room)?;
        let row = self.rooms.get(at)?;
        self.check_service_history(at, Some(archive))?;
        let sessions = archive.sessions();
        let cold = archive.next_applied_original(cursor.after, cursor.through, |cold| {
            let kind = cold.original.kind();
            if kind == Kind::PEER {
                let peer = cold.auth.peer.ok_or(Fault::Authentication)?;
                let current = row.current_peer_announcement(&peer, cold.original.hash());
                return Ok(current == Some(cold.sequence));
            }
            if cold.requested || !session_bound(kind) {
                return Ok(false);
            }
            let signer = row.historical_signer(cold.auth, sessions)?;
            let phase = if signer.terminal {
                signer.phase
            } else {
                row.latest_session(signer.owner.session, sessions)?.phase
            };
            Ok(matches!(
                phase,
                SessionPhase::Active | SessionPhase::Closing
            ))
        })?;
        let Some(cold) = cold else {
            return Ok(None);
        };
        self.committed_attribution(at, row, &cold, sessions)?;
        let next = ServiceBootstrap {
            after: cold.sequence.get(),
            ..cursor
        };
        Ok(Some((next, cold.original)))
    }
}
