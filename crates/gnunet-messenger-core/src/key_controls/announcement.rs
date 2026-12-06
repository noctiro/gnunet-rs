//! Current and explicitly referenced historical announcements use one actual
//! possessed key, original recipient DH key and authenticated signing scope.
use super::*;
use gnunet_types::{AbsoluteTime, RelativeTime};

const REFRESH_LIFETIME: RelativeTime = RelativeTime::from_micros(60_000_000);

/// The caller's operation deadline and requested wire lifetime, measured
/// from the same logical clock observation. The retained DH key can shorten
/// both; the caller's deadline only limits local signing and sending.
pub struct AnnouncementTiming {
    now: AbsoluteTime,
    deadline: AbsoluteTime,
    lifetime: RelativeTime,
}

impl AnnouncementTiming {
    /// Build the timing for a new announcement. Returns `Timeout` if the
    /// deadline has passed or the requested wire lifetime is zero.
    pub fn new(
        now: AbsoluteTime,
        deadline: AbsoluteTime,
        lifetime: RelativeTime,
    ) -> Result<Self, Error> {
        if now >= deadline || lifetime == RelativeTime::ZERO {
            return Err(Fault::Timeout.into());
        }
        Ok(Self {
            now,
            deadline,
            lifetime,
        })
    }

    pub(crate) fn refresh(now: u64, deadline: u64) -> Result<Self, Error> {
        Self::new(
            AbsoluteTime::from_micros(now),
            AbsoluteTime::from_micros(deadline),
            REFRESH_LIFETIME,
        )
    }

    fn bound_to_key(self, key_until: u64) -> Result<(RelativeTime, u64), Error> {
        let now = self.now.as_micros();
        if key_until <= now {
            return Err(Fault::Timeout.into());
        }
        let lifetime = self.lifetime.as_micros().min(key_until - now);
        let deadline = self.deadline.as_micros().min(now + lifetime);
        if deadline == u64::MAX {
            return Err(Fault::Timeout.into());
        }
        Ok((RelativeTime::from_micros(lifetime), deadline))
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Prepare a real own ANNOUNCEMENT from a possessed current-epoch key and
    /// the original retained ephemeral recipient public key.
    pub fn prepare_announcement(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        id: ShortHash,
        timing: AnnouncementTiming,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<Operation<'id>, Error> {
        let author = self.local_author(source, member)?;
        let row = self.rooms.get(source.room)?;
        let epoch = row.find_epoch(&row.current_epoch).ok_or(Fault::NotReady)?;
        let previous = row.find_node(&row.last_message).ok_or(Fault::NotReady)?;
        if self.verified_key_control_epoch(source.room, previous)? != epoch {
            return Err(Error::AttributionConflict);
        }
        let snapshot = row.epochs.get(epoch)?;
        if !snapshot.is_complete()
            || !row.epoch_has_member(snapshot, row.sessions.get(member.slot)?.contact)
        {
            return Err(Error::Permission);
        }
        let scope = Scope {
            author,
            epoch,
            position: SigningPosition {
                previous: row.last_message,
                epoch: row.current_epoch,
            },
        };
        self.announcement_in_scope(scope, id, timing, entropy)
    }
    pub(super) fn prepare_announcement_for_event(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        event: Hash,
        timing: AnnouncementTiming,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<Operation<'id>, Error> {
        let scope = self.key_control_scope(source, member, event)?;
        let row = self.rooms.get(source.room)?;
        let node = row
            .history
            .get(row.find_node(&event).ok_or(Fault::NotFound)?)?;
        let Body::Announcement { identifier, .. } = node.body(&self.frames)? else {
            return Err(Error::Permission);
        };
        self.announcement_in_scope(scope, *identifier, timing, entropy)
    }
    fn announcement_in_scope(
        &mut self,
        scope: Scope<'id>,
        id: ShortHash,
        timing: AnnouncementTiming,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<Operation<'id>, Error> {
        let epoch = self
            .rooms
            .get(scope.author.source().room)?
            .epochs
            .get(scope.epoch)?;
        let (_, group) = epoch
            .groups
            .iter()
            .find(|(_, g)| g.identifier == id && g.valid)
            .ok_or(Fault::NotReady)?;
        let ephemeral = epoch.ephemeral.as_ref().ok_or(Fault::NotReady)?;
        let now = timing.now.as_micros();
        let (timeout, deadline) = timing.bound_to_key(ephemeral.valid_until)?;
        let key = group.key.as_ref().ok_or(Fault::NotReady)?;
        let public_key = *ephemeral.public.as_bytes();
        let mut nonce = [0; 32];
        entropy.fill(&mut nonce).map_err(|_| Fault::Entropy)?;
        if epoch.nonces.iter().any(|n| n.value == nonce) {
            return Err(Fault::Replay.into());
        }
        let zero = [0; 64];
        let draft = Body::Announcement {
            identifier: &id,
            public_key: &public_key,
            nonce: &nonce,
            timeout,
            hmac: &zero,
        };
        let mac = crypto::group::message_mac(draft, key)?;
        self.queue_sign_at(
            scope.author,
            None,
            Body::Announcement {
                identifier: &id,
                public_key: &public_key,
                nonce: &nonce,
                timeout,
                hmac: &mac,
            },
            scope.position,
            now,
            deadline,
        )
    }
}
