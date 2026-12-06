//! Access to a locally held master bound to this client's verified announcement.
use super::{Client, Error, LocalKeyStatus};
use gnunet_pils::{ActiveIdentity, MasterKey};

impl<const O: usize> Client<'_, O> {
    /// Borrow only the current matched local key, preventing concurrent mutation.
    #[must_use]
    pub fn local_key(&self) -> Option<&ActiveIdentity> {
        self.core.local_key()
    }
    /// Enable existing persisted IKM without file creation or a writer claim.
    pub fn enable_local_key(&mut self, master: MasterKey) -> Result<LocalKeyStatus, Error> {
        Ok(self.core.enable_local_key(master)?)
    }
    /// Retire local key/IKM access without changing public service requests.
    pub fn disable_local_key(&mut self) {
        self.core.disable_local_key();
    }
    /// Explicitly construct a separate matched key owner; outer Node owns its epochs.
    pub fn with_active_seed<T>(&self, construct: impl FnOnce(&[u8; 32]) -> T) -> Result<T, Error> {
        Ok(self.core.with_active_seed(construct)?)
    }
}
