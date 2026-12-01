//! Member identity, read bounds and working-session coordinates.

use super::RoomRow;
use crate::{
    ContactKey, Error, Hash, PublicKey, SessionPhase, ShortHash, Slot, archive::ArchivedSessions,
};
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;

/// The same room-local session before and after working storage moves.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct SessionKey {
    lineage: NonZeroU64,
    generation: NonZeroU64,
}

impl SessionKey {
    pub(crate) const fn first(lineage: NonZeroU64) -> Self {
        Self {
            lineage,
            generation: NonZeroU64::MIN,
        }
    }

    pub(crate) fn from_parts(lineage: u64, generation: u64) -> Result<Self, Error> {
        Ok(Self {
            lineage: NonZeroU64::new(lineage).ok_or(Fault::Malformed)?,
            generation: NonZeroU64::new(generation).ok_or(Fault::Malformed)?,
        })
    }

    pub(crate) const fn lineage(self) -> u64 {
        self.lineage.get()
    }

    pub(crate) const fn generation(self) -> u64 {
        self.generation.get()
    }

    pub(crate) fn successor(self) -> Result<Self, Error> {
        Ok(Self {
            generation: self.generation.checked_add(1).ok_or(Fault::Overflow)?,
            ..self
        })
    }

    pub(crate) fn predecessor(self) -> Option<Self> {
        let generation = NonZeroU64::new(self.generation.get() - 1)?;
        Some(Self { generation, ..self })
    }

    pub(crate) fn covers(self, earlier: Self) -> bool {
        self.lineage == earlier.lineage && earlier.generation <= self.generation
    }
}

pub(crate) struct SessionRow {
    /// Stable identity of the contact that owns this signing lineage.
    pub contact: ContactKey,
    /// Original id value.
    pub id: ShortHash,
    /// Original authorized public signing key; no secret key is returned.
    pub public: PublicKey,
    /// Original hpke value.
    pub hpke: PublicKey,
    /// HPKE key at entry into this signing generation, before any rejoin.
    pub entry_hpke: PublicKey,
    /// The room-local identity; independent of this row's working slot.
    pub key: SessionKey,
    /// Original known from value.
    pub known_from: u64,
    /// Original phase value.
    pub phase: SessionPhase,
    /// Original first bound value.
    pub first_bound: Hash,
    /// Original last bound value.
    pub last_bound: Hash,
    /// The signed edge to the next session. Later bounds do not replace it.
    pub transition: Option<SessionTransition>,
    /// Original completed at value.
    pub completed_at: Option<u64>,
    /// Restored history is not a current authenticated session.
    pub archived: bool,
    /// Actual phase accepted in the committed historical image.
    pub historical_phase: SessionPhase,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct SessionTransition {
    pub(crate) anchor: Hash,
}

impl SessionRow {
    pub(crate) fn has_live_authority(&self) -> bool {
        !self.archived && matches!(self.phase, SessionPhase::Active | SessionPhase::Closing)
    }

    /// Historical closing ancestry can finish without restoring a live member.
    pub(crate) fn needs_completion(&self) -> bool {
        self.phase == SessionPhase::Closing
            || self.archived && self.historical_phase == SessionPhase::Closing
    }

    pub(crate) const fn read_bounds(&self) -> SessionReadBounds {
        SessionReadBounds::new(self.known_from, self.completed_at)
    }

    pub(crate) const fn original_phase(&self) -> SessionPhase {
        if self.archived {
            self.historical_phase
        } else {
            self.phase
        }
    }

    fn signer(&self, at: Slot) -> SessionSigner {
        SessionSigner {
            owner: Owner {
                contact: self.contact,
                session: self.key,
            },
            id: self.id,
            bounds: self.read_bounds(),
            phase: self.original_phase(),
            working: Some(at),
            terminal: self.transition.is_none(),
        }
    }
}

pub(crate) struct SessionSigner {
    pub(crate) owner: Owner,
    pub(crate) id: ShortHash,
    pub(crate) bounds: SessionReadBounds,
    pub(crate) phase: SessionPhase,
    pub(crate) working: Option<Slot>,
    pub(crate) terminal: bool,
}

/// The exact sequence interval from one authenticated signing session.
/// It has no source or live membership authority.
#[derive(Clone, Copy)]
pub(crate) struct SessionReadBounds {
    from: u64,
    through: Option<u64>,
}

impl SessionReadBounds {
    pub(crate) const fn new(from: u64, through: Option<u64>) -> Self {
        Self { from, through }
    }

    pub(crate) fn contains(self, sequence: u64) -> bool {
        sequence >= self.from && self.through.is_none_or(|until| sequence <= until)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Owner {
    /// Stable identity of the contact that owns this signing lineage.
    pub contact: ContactKey,
    /// Identity of the exact signing session within the room.
    pub session: SessionKey,
}
#[derive(Clone, Copy)]
pub(crate) struct Authentication {
    /// Original owner value.
    pub owner: Option<Owner>,
    /// Direct working lookup for the member author. Archive rows omit it.
    pub session: Option<Slot>,
    /// Original authorized public signing key; no secret key is returned.
    pub public: PublicKey,
    /// Original peer value.
    pub peer: Option<[u8; 32]>,
}

impl Owner {
    pub(crate) fn covers(self, earlier: Self) -> bool {
        self.contact == earlier.contact && self.session.covers(earlier.session)
    }
}

impl RoomRow<'_> {
    pub(crate) fn find_session(&self, key: SessionKey) -> Option<(Slot, &SessionRow)> {
        self.sessions.iter().find(|(_, row)| row.key == key)
    }

    /// Resolve the stable signer against current records. A working coordinate
    /// must still describe the exact key and cannot confer another member's
    /// authority. A borrowed original supplies only the stable identity.
    pub(crate) fn resolve_signing_session(
        &self,
        auth: Authentication,
    ) -> Result<(Slot, &SessionRow), Error> {
        let owner = auth.owner.ok_or(Fault::Authentication)?;
        if auth.peer.is_some() {
            return Err(Fault::Authentication.into());
        }
        let matches = |row: &SessionRow| {
            row.key == owner.session && row.contact == owner.contact && row.public == auth.public
        };
        if let Some(at) = auth.session {
            let row = self.sessions.get(at)?;
            return if matches(row) {
                Ok((at, row))
            } else {
                Err(Fault::Authentication.into())
            };
        }
        self.find_session(owner.session)
            .filter(|(_, row)| matches(row))
            .ok_or_else(|| Fault::Authentication.into())
    }

    /// Resolve an exact accepted signer without granting authority to a retired slot.
    pub(crate) fn historical_signer(
        &self,
        auth: Authentication,
        archived: ArchivedSessions<'_>,
    ) -> Result<SessionSigner, Error> {
        if auth.session.is_some() {
            let (at, row) = self.resolve_signing_session(auth)?;
            return Ok(row.signer(at));
        }
        let owner = auth.owner.ok_or(Fault::Authentication)?;
        if auth.peer.is_some() {
            return Err(Fault::Authentication.into());
        }
        if let Some((at, row)) = self.find_session(owner.session) {
            if row.contact == owner.contact && row.public == auth.public {
                return Ok(row.signer(at));
            }
        } else if let Some(settled) = archived.find(owner.session)?
            && settled.matches_signer(owner, auth.public)
        {
            return Ok(settled.signer());
        }
        Err(Fault::Authentication.into())
    }

    /// Latest validated generation of the original lineage, including completed sessions.
    pub(crate) fn latest_session(
        &self,
        key: SessionKey,
        archived: ArchivedSessions<'_>,
    ) -> Result<SessionSigner, Error> {
        let mut working: Option<(Slot, &SessionRow)> = None;
        for (at, row) in self
            .sessions
            .iter()
            .filter(|(_, row)| row.key.lineage() == key.lineage())
        {
            // A later generation requires a signed transition from this one.
            if row.transition.is_none() {
                return Ok(row.signer(at));
            }
            if working.is_none_or(|(_, old)| old.key < row.key) {
                working = Some((at, row));
            }
        }
        let settled = archived.latest(key.lineage())?;
        match (working, settled) {
            (Some((at, row)), other) if other.is_none_or(|other| row.key > other.key()) => {
                Ok(row.signer(at))
            }
            (_, Some(settled)) => Ok(settled.signer()),
            _ => Err(Fault::Authentication.into()),
        }
    }
}
