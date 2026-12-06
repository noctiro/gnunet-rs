//! Optional private authority attached to verified public announcements.
use super::{ByteStorage, Client, EncodedStorage, Identity, LocalKeyStatus};
use crate::{ActiveIdentity, MasterKey, Profile};
use gnunet_types::Error;

/// The private master survives MQ loss. Only a matched current announcement
/// permits borrowing its active identity or constructing another seed owner.
pub(super) struct LocalKeys {
    master: MasterKey,
    state: Match,
}

#[expect(
    clippy::large_enum_variant,
    reason = "The no-alloc local-key owner retains one active identity inline; builds without local-key omit the field"
)]
enum Match {
    Waiting,
    Mismatch,
    Matched(ActiveIdentity),
}

impl LocalKeys {
    pub(super) const fn status(&self) -> LocalKeyStatus {
        match self.state {
            Match::Waiting => LocalKeyStatus::Waiting,
            Match::Mismatch => LocalKeyStatus::Mismatch,
            Match::Matched(_) => LocalKeyStatus::Matched,
        }
    }

    pub(super) fn observe(
        &mut self,
        identity: Identity<'_>,
        profile: Profile,
    ) -> Result<(), Error> {
        let active = self.master.derive(&identity.address_hash, profile)?;
        self.state = if active.public_key() == identity.peer {
            Match::Matched(active)
        } else {
            Match::Mismatch
        };
        Ok(())
    }

    pub(super) fn lost(&mut self) {
        self.state = Match::Waiting;
    }
}

impl<'a, const O: usize, const F: usize, const H: usize, R: EncodedStorage, A: ByteStorage>
    Client<'a, O, F, H, R, A>
{
    /// Borrow a matched current local key. Rust prevents rotation/loss while the
    /// borrow is live; no secret key is exposed for a mismatched master.
    ///
    /// ```compile_fail
    /// use gnunet_pils::client::Client;
    /// fn close_while_borrowed(owner: &mut Client<'_>) {
    ///     let key = owner.local_key();
    ///     owner.close();
    ///     if let Some(key) = key { let _peer = key.public_key(); }
    /// }
    /// ```
    #[must_use]
    pub fn local_key(&self) -> Option<&ActiveIdentity> {
        match &self.keys.as_ref()?.state {
            Match::Matched(key) => Some(key),
            _ => None,
        }
    }

    /// Check a supplied master against the current announcement before publication.
    pub fn enable_local_key(&mut self, master: MasterKey) -> Result<LocalKeyStatus, Error> {
        self.open()?;
        let mut keys = LocalKeys {
            master,
            state: Match::Waiting,
        };
        if let Some(identity) = self.identity {
            keys.observe(identity, self.profile)?;
        }
        let status = keys.status();
        self.keys = Some(keys);
        Ok(status)
    }

    /// Construct another key owner only from the currently matched announcement.
    pub fn with_active_seed<T>(&self, construct: impl FnOnce(&[u8; 32]) -> T) -> Result<T, Error> {
        let keys = self.keys.as_ref().ok_or(Error::NotReady)?;
        if !matches!(keys.state, Match::Matched(_)) {
            return Err(Error::NotReady);
        }
        let identity = self.identity.ok_or(Error::NotReady)?;
        keys.master
            .with_active_seed(&identity.address_hash, self.profile, construct)
    }

    /// Drop the local master and any current key; public service requests remain usable.
    pub fn disable_local_key(&mut self) {
        self.keys = None;
    }
}
