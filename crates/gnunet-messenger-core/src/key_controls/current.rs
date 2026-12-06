//! Key-control messages for the current epoch.

use crate::{engine::Core, *};
use gnunet_types::Error as Fault;
use wire::body::Body;

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Create the exact official identifier bits from an explicit entropy port.
    /// None means announcement(level0, group0); Some(level) means a group.
    pub fn fresh_identifier(
        &self,
        level: Option<u32>,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<ShortHash, Error> {
        if level.is_some_and(|l| {
            l >= usize::BITS
                || l >= 128
                || 1usize
                    .checked_shl(l)
                    .is_none_or(|n| n > self.limits.sessions_per_room)
        }) {
            return Err(Fault::InvalidInput.into());
        }
        let mut id = [0; 32];
        entropy.fill(&mut id).map_err(|_| Fault::Entropy)?;
        id[0] = match (self.profile.endian, level) {
            (wire::profile::Endian::Little, Some(l)) => ((l as u8) << 1) | 1,
            (wire::profile::Endian::Big, Some(l)) => (l as u8) | 0x80,
            (_, None) => 0,
        };
        Ok(id)
    }
    /// Prepare the official AUTHORIZATION transfer for one admitted announcement
    /// or group proposal, using the possessed target and wrapping-group keys.
    ///
    /// # Errors
    /// Refuses stale epochs, invalid group relations, missing keys and original
    /// member/source failures before queuing the signer operation.
    pub fn prepare_authorization(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        identifier: ShortHash,
        event: Hash,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.local_sender(source, member)?;
        let (authorization, expires) =
            self.authorization_fields(source, member, identifier, event)?;
        self.prepare_send(
            source,
            member,
            authorization.body(),
            now,
            deadline.min(expires),
        )
    }
    /// Compute and queue an actual key-authenticated revolution; receipt changes validity.
    pub fn prepare_revolution(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        id: ShortHash,
        entropy: &mut impl crypto::Entropy,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.local_sender(source, member)?;
        let row = self.rooms.get(source.room)?;
        let e = row
            .epochs
            .get(row.find_epoch(&row.current_epoch).ok_or(Fault::NotReady)?)?;
        let (_, g) = e
            .groups
            .iter()
            .find(|(_, g)| g.identifier == id && g.valid)
            .ok_or(Fault::NotReady)?;
        let mut nonce = [0; 32];
        entropy.fill(&mut nonce).map_err(|_| Fault::Entropy)?;
        if e.nonces.iter().any(|n| n.value == nonce) {
            return Err(Fault::Replay.into());
        }
        let zero = [0; 64];
        let draft = Body::Revolution {
            identifier: &id,
            nonce: &nonce,
            hmac: &zero,
        };
        let mac = crypto::group::message_mac(draft, g.key.as_ref().ok_or(Fault::NotReady)?)?;
        self.prepare_send(
            source,
            member,
            Body::Revolution {
                identifier: &id,
                nonce: &nonce,
                hmac: &mac,
            },
            now,
            deadline,
        )
    }
}
